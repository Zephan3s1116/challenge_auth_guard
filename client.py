from cryptography.hazmat.primitives.asymmetric import ed25519
from auth.challenge import sign_challenge
from server import AuthServer


def main():
    server = AuthServer()

    client_private = ed25519.Ed25519PrivateKey.generate()
    client_public = client_private.public_key()
    server.register_user("alice", client_public)

    challenge = server.issue_challenge("alice")
    sig = sign_challenge(client_private, challenge)

    print("First login attempt:", server.authenticate(challenge, sig))
    print("Replayed login attempt:", server.authenticate(challenge, sig))


if __name__ == "__main__":
    main()
