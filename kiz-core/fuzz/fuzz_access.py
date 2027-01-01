"""The dashboard's share (kiz_core.dashboard.access.Verifier.verify): any Cf-Access-Jwt-Assertion header a client
sends is its claims or Refused, never another exception (an exception would be a 500, not a refusal)."""

from kiz_core.dashboard import access

TEAM, AUD = "kiz-sample", "a" * 64
# a sample RSA key (n of 2048 bits, e 65537); no token here is signed with it
KEYS = {"keys": [{"kty": "RSA", "kid": "k1", "e": "AQAB",
                  "n": "u1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0_IzW7yWR7QkrmBL7jTKEn5u-qKhbwKfBst"
                       "Ix-bfz9zCa5gZ7AWE3Ttkr3G8cjT4fhvmK0P1Gg8Y0jEaK1ZDZ7jS2y0xqgR5o4eQ3J9f0g7k9cM2n1b3v4x5z6y8w0q1r2"
                       "s3t4u5v6w7x8y9z0A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8S9T0U1V2W3X4Y5Z6a7b8c9d0e1f2g3h4i5j6k7l8m9n"
                       "0o1p2q3r4s5t6u7v8w9x0y1z2A3B4C5D6E7F8G9H0I1J2K3L4M5N6O7P8Q9R0S1T2U3V4W5X6Y7Z8a9b0c1d2e3f4g5h6Q"}]}
verifier = access.Verifier(TEAM, AUD, fetch=lambda url: KEYS)


def one(data: bytes) -> None:
    try:
        verifier.verify(data.decode("utf-8", "surrogateescape"))
    except access.Refused:
        pass
