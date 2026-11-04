from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

fixture = Path(__file__).resolve().parent
policy = (fixture / 'policy.json').read_bytes()
signature = (fixture / 'policy.sig').read_bytes()
public_key = load_pem_public_key((fixture / 'policy-public.pub').read_bytes())
public_key.verify(signature, policy)
try:
    public_key.verify(signature, policy + b' ')
except InvalidSignature:
    print('Fixture LAB_ONLY : signature valide, altération refusée')
else:
    raise AssertionError('altération de politique acceptée')
