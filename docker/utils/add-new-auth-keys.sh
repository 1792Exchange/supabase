#!/bin/sh
#
# Add asymmetric key pair and opaque API keys to a self-hosted Supabase installation.
#
# Reads JWT_SECRET from .env and generates:
#   - EC P-256 key pair, or ML-DSA-65 key pair with --alg ML-DSA-65 (JWT_KEYS, JWT_JWKS)
#   - Opaque API keys (SUPABASE_PUBLISHABLE_KEY, SUPABASE_SECRET_KEY)
#   - Internal: JWT API keys signed with the chosen algorithm (ANON_KEY_ASYMMETRIC, SERVICE_ROLE_KEY_ASYMMETRIC)
#
# Usage:
#   sh add-new-auth-keys.sh              # Interactive: prints keys, prompts to update .env
#   sh add-new-auth-keys.sh --update-env # Prints keys and writes them to .env
#   sh add-new-auth-keys.sh --alg ML-DSA-65 # Post-quantum key pair (default: ES256)
#   sh add-new-auth-keys.sh --update-env --alg ML-DSA-65 # Both; --update-env must come first
#   sh add-new-auth-keys.sh | tee keys   # Non-interactive: prints keys only
#
# Prerequisites:
#   - .env file with JWT_SECRET set (run generate-keys.sh first)
#   - node (>= 16, or >= 24.7 for ML-DSA-65) or docker
#
# ML-DSA-65 (RFC 9964) is ML-DSA-only: the oct HS256 key is left out of JWT_KEYS
# and JWT_JWKS, so services verify with the ML-DSA key and nothing else.
#

set -e

usage() {
    echo "Usage: sh add-new-auth-keys.sh [--update-env] [--alg ES256|ML-DSA-65]"
    echo ""
    echo "  --alg ALG       Signing algorithm: ES256 (default) or ML-DSA-65."
    echo "                  ML-DSA-65 is ML-DSA-only: no oct HS256 key is added to"
    echo "                  JWT_KEYS or JWT_JWKS. Needs node >= 24.7 or docker."
    echo "  --update-env    Write the generated keys to .env without prompting."
    echo "                  Only read as the first argument."
}

KEY_ALG=ES256
# --update-env counts only as the first argument, as it always has.
update_env_flag=false
[ "${1:-}" = "--update-env" ] && update_env_flag=true
while [ $# -gt 0 ]; do
    case "$1" in
        --alg)
            if [ $# -lt 2 ]; then
                usage
                exit 1
            fi
            KEY_ALG="$2"
            shift 2
            ;;
        *)
            # Unknown arguments are ignored, as they always were.
            shift
            ;;
    esac
done

case "$KEY_ALG" in
    ES256) min_node_major=16; min_node_minor=0 ;;
    ML-DSA-65) min_node_major=24; min_node_minor=7 ;;
    *)
        usage
        exit 1
        ;;
esac
export KEY_ALG

node_ok() {
    command -v node >/dev/null 2>&1 || return 1
    version=$(node -v 2>/dev/null | sed 's/^v//')
    major=$(echo "$version" | cut -d. -f1)
    minor=$(echo "$version" | cut -d. -f2)
    [ -n "$major" ] && [ -n "$minor" ] 2>/dev/null || return 1
    [ "$major" -gt "$min_node_major" ] 2>/dev/null && return 0
    [ "$major" -eq "$min_node_major" ] && [ "$minor" -ge "$min_node_minor" ] 2>/dev/null
}

# Resolve how to run node: local install (>= 16, >= 24.7 for ML-DSA-65) preferred, docker fallback.
if node_ok; then
    node_runner="node"
else
    if command -v node >/dev/null 2>&1; then
        echo "Local node $(node -v) is too old (need >= $min_node_major.$min_node_minor), falling back to docker."
    fi

    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: requires either node (>= $min_node_major.$min_node_minor) or docker."
        exit 1
    fi

    if ! ${DOCKER:-docker} info >/dev/null; then
        echo "Error: cannot connect to the Docker daemon."
        exit 1
    fi

    if ! ${DOCKER:-docker} image inspect node:26-alpine >/dev/null 2>&1; then
        echo "Pulling node:26-alpine (first-run only)..."
        ${DOCKER:-docker} pull node:26-alpine
    fi

    node_runner="${DOCKER:-docker} run --rm -e KEY_ALG node:26-alpine node"
fi

# Read JWT_SECRET from .env
if [ ! -f .env ]; then
    echo "Error: .env file not found. Run generate-keys.sh first."
    exit 1
fi

jwt_secret=$(grep '^JWT_SECRET=' .env | cut -d= -f2- | tr -d '\r')
if [ -z "$jwt_secret" ]; then
    echo "Error: JWT_SECRET not found in .env. Run generate-keys.sh first."
    exit 1
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

# Node.js does the crypto-heavy work:
#   - EC P-256 or ML-DSA-65 keypair generation
#   - JWKS construction (with symmetric key included for ES256 only)
#   - ES256 or ML-DSA-65 JWT signing
#   - Opaque API key generation with checksum
$node_runner -e '
const crypto = require("crypto");

const jwtSecret = process.argv[1];
const keyAlg = process.env.KEY_ALG;
const isMlDsa = keyAlg === "ML-DSA-65";

// Generate keypair and export as JWK
const { privateKey } = isMlDsa
    ? crypto.generateKeyPairSync("ml-dsa-65")
    : crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwkPrivate = privateKey.export({ format: "jwk" });

const kid = crypto.randomUUID();

// Symmetric key as JWK (base64url-encoded)
const octKey = {
    kty: "oct",
    k: Buffer.from(jwtSecret).toString("base64url"),
    alg: "HS256"
};

// RFC 9964 AKP key: "priv" is the 32-byte seed, "pub" the public key.
const ecPrivate = { kty: "EC", kid, use: "sig", key_ops: ["sign", "verify"], alg: "ES256", ext: true,
    crv: jwkPrivate.crv, x: jwkPrivate.x, y: jwkPrivate.y, d: jwkPrivate.d };
const ecPublic = { kty: "EC", kid, use: "sig", key_ops: ["verify"], alg: "ES256", ext: true,
    crv: jwkPrivate.crv, x: jwkPrivate.x, y: jwkPrivate.y };
const akpPrivate = { kty: "AKP", kid, use: "sig", key_ops: ["sign", "verify"], alg: "ML-DSA-65",
    pub: jwkPrivate.pub, priv: jwkPrivate.priv };
const akpPublic = { kty: "AKP", kid, use: "sig", key_ops: ["verify"], alg: "ML-DSA-65",
    pub: jwkPrivate.pub };

// JWKS with private key (for Auth to sign tokens)
// JWKS with public key only (for PostgREST, Realtime, Storage to verify)
// ML-DSA-65 is ML-DSA-only: no symmetric key.
const jwksKeypair = { keys: isMlDsa ? [akpPrivate] : [ecPrivate, octKey] };
const jwksPublic = { keys: isMlDsa ? [akpPublic] : [ecPublic, octKey] };

// Sign JWT. ML-DSA is pure (no digest, empty context) over the JWS signing input.
function signJwt(payload) {
    const header = { alg: keyAlg, typ: "JWT", kid };
    const b64Header = Buffer.from(JSON.stringify(header)).toString("base64url");
    const b64Payload = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const data = b64Header + "." + b64Payload;
    const sig = (isMlDsa
        ? crypto.sign(null, Buffer.from(data), privateKey)
        : crypto.sign("SHA256", Buffer.from(data), {
            key: privateKey,
            dsaEncoding: "ieee-p1363"
        })).toString("base64url");
    return data + "." + sig;
}

const iat = Math.floor(Date.now() / 1000);
const exp = iat + 5 * 365 * 24 * 3600; // 5 years

const anonJwt = signJwt({ role: "anon", iss: "supabase", iat, exp });
const serviceJwt = signJwt({ role: "service_role", iss: "supabase", iat, exp });

// Generate opaque API keys with checksum
const PROJECT_REF = "supabase-self-hosted";

function generateOpaqueKey(prefix) {
    const random = crypto.randomBytes(17).toString("base64url").slice(0, 22);
    const intermediate = prefix + random;
    const checksum = crypto.createHash("sha256")
        .update(PROJECT_REF + "|" + intermediate)
        .digest("base64url")
        .slice(0, 8);
    return intermediate + "_" + checksum;
}

const publishableKey = generateOpaqueKey("sb_publishable_");
const secretKey = generateOpaqueKey("sb_secret_");

// Output as KEY=value lines for shell to parse
console.log("SUPABASE_PUBLISHABLE_KEY=" + publishableKey);
console.log("SUPABASE_SECRET_KEY=" + secretKey);
console.log("ANON_KEY_ASYMMETRIC=" + anonJwt);
console.log("SERVICE_ROLE_KEY_ASYMMETRIC=" + serviceJwt);
console.log("JWT_KEYS=" + JSON.stringify(jwksKeypair.keys));
console.log("JWT_JWKS=" + JSON.stringify(jwksPublic));
' "$jwt_secret" > "$tmpdir/output"

# Read generated values
SUPABASE_PUBLISHABLE_KEY=$(grep '^SUPABASE_PUBLISHABLE_KEY=' "$tmpdir/output" | cut -d= -f2-)
SUPABASE_SECRET_KEY=$(grep '^SUPABASE_SECRET_KEY=' "$tmpdir/output" | cut -d= -f2-)
ANON_KEY_ASYMMETRIC=$(grep '^ANON_KEY_ASYMMETRIC=' "$tmpdir/output" | cut -d= -f2-)
SERVICE_ROLE_KEY_ASYMMETRIC=$(grep '^SERVICE_ROLE_KEY_ASYMMETRIC=' "$tmpdir/output" | cut -d= -f2-)
JWT_KEYS=$(grep '^JWT_KEYS=' "$tmpdir/output" | cut -d= -f2-)
JWT_JWKS=$(grep '^JWT_JWKS=' "$tmpdir/output" | cut -d= -f2-)

echo ""
echo "SUPABASE_PUBLISHABLE_KEY=${SUPABASE_PUBLISHABLE_KEY}"
echo "SUPABASE_SECRET_KEY=${SUPABASE_SECRET_KEY}"
echo ""
echo "JWT_KEYS=${JWT_KEYS}"
echo ""
echo "JWT_JWKS=${JWT_JWKS}"
echo ""

# ML-DSA-65 JWTs are about 4.6 KB, over Realtime's default 4096-byte header value limit.
REALTIME_MAX_HEADER_LENGTH=
if [ "$KEY_ALG" = "ML-DSA-65" ]; then
    REALTIME_MAX_HEADER_LENGTH=16384
    echo "REALTIME_MAX_HEADER_LENGTH=${REALTIME_MAX_HEADER_LENGTH}"
    echo ""
fi
echo "Ensure the following configuration is uncommented in docker-compose.yml for the asymmetric key pair to work:"
echo ""
echo "  Auth:     GOTRUE_JWT_KEYS: \${JWT_KEYS:-[]}"
echo "  Realtime: API_JWT_JWKS: \${JWT_JWKS:-{\"keys\":[]}}"
echo "  Storage:  JWT_JWKS: \${JWT_JWKS:-{\"keys\":[]}}"
echo "  Functions:  SUPABASE_JWKS: \${JWT_JWKS:-{\"keys\":[]}}"
echo ""

if [ "$update_env_flag" = "true" ]; then
    update_env=true
elif test -t 0; then
    printf "Update .env file? (y/N) "
    read -r REPLY
    case "$REPLY" in
        [Yy]) update_env=true ;;
        *) update_env=false ;;
    esac
else
    echo "Running non-interactively. Pass --update-env to write to .env."
    update_env=false
fi

if [ "$update_env" != "true" ]; then
    exit 0
fi

echo "Updating .env..."

env_vars="SUPABASE_PUBLISHABLE_KEY SUPABASE_SECRET_KEY ANON_KEY_ASYMMETRIC SERVICE_ROLE_KEY_ASYMMETRIC JWT_KEYS JWT_JWKS"
[ -n "$REALTIME_MAX_HEADER_LENGTH" ] && env_vars="$env_vars REALTIME_MAX_HEADER_LENGTH"

# Append new variables if they don't exist, or update them if they do
for var in $env_vars; do
    eval "val=\$$var"
    if grep -q "^${var}=" .env; then
        sed -i.old -e "s|^${var}=.*$|${var}=${val}|" .env
    else
        echo "${var}=${val}" >> .env
    fi
done

# Uncomment new auth configuration in docker-compose.yml
echo "Updating docker-compose.yml..."
if [ ! -f docker-compose.yml ]; then
    echo "Error: docker-compose.yml not found in $(pwd)"
    exit 1
fi

# Always fall through to the grep check
sed -i.old \
    -e '/^[ ]*#GOTRUE_JWT_KEYS:/ s/#//' \
    -e '/^[ ]*#API_JWT_JWKS:/ s/#//' \
    -e '/^[ ]*#JWT_JWKS:/ s/#//' \
    -e '/^[ ]*#SUPABASE_JWKS:/ s/#//' \
    docker-compose.yml || true

if grep -q '^[ ]*GOTRUE_JWT_KEYS:' docker-compose.yml && \
   grep -q '^[ ]*API_JWT_JWKS:' docker-compose.yml && \
   grep -q '^[ ]*JWT_JWKS:' docker-compose.yml && \
   grep -q '^[ ]*SUPABASE_JWKS:' docker-compose.yml; then
    echo "Done."
else
    echo "Warning: could not edit docker-compose.yml. Uncomment auth configuration manually."
fi
