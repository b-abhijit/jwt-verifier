from fastapi import FastAPI
from pydantic import BaseModel
from jose import jwt, JWTError, ExpiredSignatureError
from jose.exceptions import JWTClaimsError
import json

app = FastAPI()

# --- The public key from the assignment ---
PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

# --- Your assigned values ---
ISSUER   = "https://idp.exam.local"
AUDIENCE = "tds-lstmcgng.apps.exam.local"

# --- Request body shape ---
class TokenRequest(BaseModel):
    token: str

@app.post("/verify")
def verify_token(body: TokenRequest):
    try:
        # Decode AND verify in one step:
        # - checks signature using the public key
        # - checks issuer (iss)
        # - checks audience (aud)
        # - checks expiry (exp)
        claims = jwt.decode(
            body.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
        )

        # Token passed all checks — return the claims
        return {
            "valid": True,
            "email": claims.get("email", ""),
            "sub":   claims.get("sub", ""),
            "aud":   claims.get("aud", ""),
        }

    except Exception:
        # Any failure (bad signature, expired, wrong audience, etc.)
        from fastapi.responses import JSONResponse
        return JSONResponse(status_code=401, content={"valid": False})