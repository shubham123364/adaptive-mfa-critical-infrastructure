
import json
import os
import getpass
import urllib.request
import urllib.error
import http.cookiejar

BASE_URL = "http://127.0.0.1:8000"

username = "employee01"
password = getpass.getpass("Account password: ")

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar)
)

def post(path, payload):
    request = urllib.request.Request(
        BASE_URL + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    try:
        with opener.open(request) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())

# Step 1: Password login
status, login = post("/auth/login", {
    "username": username,
    "password": password
})

print("\nPassword login HTTP:", status)

if status != 200:
    print("Login failed:", login)
    raise SystemExit(1)

challenge_id = login["challenge"]["challenge_id"]
print("Risk decision:", login["decision"])
print("MFA methods:", login["challenge"]["allowed_methods"])
print("Challenge received:", bool(challenge_id))

# Step 2: Submit TOTP
otp = getpass.getpass("\nCurrent 6-digit TOTP: ")

status, result = post("/mfa/totp/verify", {
    "challenge_id": challenge_id,
    "code": otp
})

print("\nTOTP verification HTTP:", status)
print("Result:", json.dumps(result, indent=2))

if status != 200:
    raise SystemExit("TOTP verification failed")

print("\nSession cookie received:",
      any(c.name == "adaptive_mfa_session" for c in jar))

# Step 3: Validate the issued session
request = urllib.request.Request(
    BASE_URL + "/webauthn/session"
)

try:
    with opener.open(request) as response:
        print("Session validation HTTP:", response.status)
        print("Session response:",
              json.dumps(json.loads(response.read()), indent=2))
except urllib.error.HTTPError as error:
    print("Session validation HTTP:", error.code)
    print(error.read().decode())
