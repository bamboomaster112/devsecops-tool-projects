import jwt

token = "header.payload.signature"
# ruleid: kbx-jwt-no-signature-check
jwt.decode(token, "k", algorithms=["HS256"], options={"verify_signature": False})
# ruleid: kbx-jwt-no-signature-check
jwt.decode(token, options={"verify_exp": True, "verify_signature": False})
# ok: kbx-jwt-no-signature-check
jwt.decode(token, "k", algorithms=["HS256"])
