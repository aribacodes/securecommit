import hashlib
import requests

data = eval(input("Enter: "))
resp = requests.get("https://example.com", verify=False)
h = hashlib.md5(b"password").hexdigest()