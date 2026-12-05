import socket
import threading
import base64
import json
import random
import uuid
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding
from securechannel import SecureChannel

onlineClients = []
clientLock = threading.Lock()

P = int("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1 29024E08 8A67CC74
020BBEA6 3B139B22 514A0879 8E3404DD EF9519B3 CD3A431B 302B0A6D F25F1437
4FE1356D 6D51C245 E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D C2007CB8 A163BF05
98DA4836 1C55D39A 69163FA8 FD24CF5F 83655D23 DCA3AD96 1C62F356 208552BB
9ED52907 7096966D 670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9 DE2BCBF6 95581718
3995497C EA956AE5 15D22618 98FA0510 15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".replace("\n", "").replace(" ", ""), 16)
G = 2


def sendMsg(info, obj, msgType):
    # server to client messages are JSON objects protected by that client's secure channel
    # the channel locks internally, as another client's thread may push a message to this client
    info["chan"].send(info["sock"], json.dumps(obj).encode(), msgType)


def handelClient(clientSocket, address):
    global P, G, onlineClients

    params = dh.DHParameterNumbers(P, G).parameters()
    dhForClient = params.generate_private_key()

    # send client nonce challenge
    nonce = random.getrandbits(128)

    clientSocket.sendall(str(nonce).encode())
    print(f"AUTH  issued a fresh random challenge {str(nonce)[:12]}... to {address[0]}:{address[1]}", flush=True)

    # receive client response (name, listenport, DHkey, nonce, signature) and verify signature

    clientSocket.settimeout(10)
    rfile = clientSocket.makefile("rb")

    try:
        handShake1 = json.loads(rfile.readline())
    
        clientName = handShake1["sender"]
        listenPort = handShake1["port"]
        clientDHKeyBytes = base64.b64decode(handShake1["pubDH"])
        serverChallenge = handShake1["challenge"]
        clientSigBytes = base64.b64decode(handShake1["signature"])

        if serverChallenge != nonce:
            print("Challenge mismatch.")
            clientSocket.close()
            return

        verifySig = {
            "sender": clientName,
            "port": listenPort,
            "pubDH": base64.b64encode(clientDHKeyBytes).decode(),
            "challenge": serverChallenge,
        }

        clientPubKey = loadPublicKey(clientName)

        if(sigCheck(clientSigBytes, json.dumps(verifySig, sort_keys=True, separators=(",", ":")).encode(), clientPubKey) == False):
            clientSocket.close()
            return

        print(f"AUTH  {clientName}: challenge matches and RSA-PSS signature verifies -> authenticated", flush=True)
    except (OSError, ValueError, KeyError, TypeError):
        # malformed handshake, unknown user, bad base64
        print("Invalid handshake, closing connection.")
        clientSocket.close()
        return

    clientSocket.settimeout(None)

    # send client serverDHkey
    pubDHBytes = dhForClient.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    clientSocket.sendall(base64.b64encode(pubDHBytes) + b"\n")

    # shared key between server and client
    pubDH = serialization.load_pem_public_key(clientDHKeyBytes)

    sharedDH = dhForClient.exchange(pubDH)

    # everything from here on goes through the secure channel
    chan = SecureChannel(sharedDH, str(nonce).encode(), f"server-{nonce}", False, "server", clientName)

    print(f"KEYS  {clientName}: DH shared secret -> 4 channel keys (HKDF-SHA256, salt = this connection's challenge)", flush=True)

    clientInfo = {"name": clientName, "addr": (address[0], int(listenPort)), "partner": None,
                  "session": None, "sock": clientSocket, "chan": chan}

    with clientLock:
        onlineClients.append(clientInfo)

    try:
        welcome = "welcome to the server " + clientName + "\nType /list to see all online users. \nType /chat username to request a chat with another user."
        sendMsg(clientInfo, {"text": welcome}, "reply")

        while True:
            try:
                msgType, data = chan.recv(rfile)
            except ValueError as e:
                # forged, modified or replayed frame: discard it and keep the connection
                print(f"[server] rejected a frame claiming to be from {clientName}: {e}")
                continue
            if chan.lastGap:
                print(f"[server] warning: {chan.lastGap} message(s) from {clientName} were lost")

            if msgType == "migration":
                # the client moved its listening port
                try:
                    newPort = int(data.decode())
                    if not 1024 <= newPort <= 65535:
                        raise ValueError
                except ValueError:
                    print(f"[server] ignored invalid migration message from {clientName}")
                    continue
                with clientLock:
                    clientInfo["addr"] = (clientInfo["addr"][0], newPort)
                print(f"[server] {clientName} moved to listening port {newPort}")
                continue
 
            if msgType != "command":
                print(f"[server] ignored unexpected message type '{msgType}' from {clientName}")
                continue

            clientMessage = data.decode(errors="replace").strip()
            parts = clientMessage.split()
            command = parts[0].lower() if parts else ""

            if command == '/endchat':
                with clientLock:
                    partner = clientInfo["partner"]
                    if partner is not None and len(parts) > 1 and clientInfo["session"] == parts[1]:
                        partner["partner"] = None
                        partner["session"] = None
                        clientInfo["partner"] = None
                        clientInfo["session"] = None
                        print(f"[server] chat ended: {clientName} / {partner['name']} (session {parts[1]})")
                    else:
                        print(f"[server] ignored '{clientMessage}' from {clientName}")
                continue
 
            # busy users can't use the other commands
            with clientLock:
                inChat = clientInfo["partner"] is not None
            if inChat and command in ('/list', '/chat'):
                sendMsg(clientInfo, {"text": "You are currently in a chat. Use /endchat to leave it first."}, "reply")
                continue

            if command == '/list':
                with clientLock:
                    userList = ' '.join([c["name"] for c in onlineClients])

                sendMsg(clientInfo, {"text": userList}, "reply")
                continue

            if command == '/chat':
                if len(parts) < 2:
                    sendMsg(clientInfo, {"text": "Wrong command format. Use /chat username."}, "reply")
                    continue
 
                requestedUser = parts[1]

                error = None
                approved = None
                sessionID = None
 
                with clientLock:
                    target = next((c for c in onlineClients if c["name"] == requestedUser), None)
 
                    if target is None:
                        error = "Could not find requested user. Please try again."
                    elif target is clientInfo:
                        error = "Can't initiate chat with yourself."
                    elif target["partner"] is not None:
                        error = "User is currently in a chat with another user, please try again later."
                    else:
                        # both users busy as soon as the server approves chat
                        sessionID = str(uuid.UUID(int=random.getrandbits(128), version=4))
                        clientInfo["partner"] = target
                        target["partner"] = clientInfo
                        clientInfo["session"] = sessionID
                        target["session"] = sessionID
                        approved = target
 
                if approved is not None:
                    try:
                        # the requested peer gets the session ID first before caller's direct connection
                        sendMsg(approved, {"peer": clientName, "session": sessionID}, "session")
                    except OSError:
                        with clientLock:
                            if clientInfo["session"] == sessionID:
                                clientInfo["partner"] = None
                                clientInfo["session"] = None
                            if approved["session"] == sessionID:
                                approved["partner"] = None
                                approved["session"] = None
                        error = "Could not reach requested user. Please try again."
                    else:
                        peerIP, peerPort = approved["addr"]
                        sendMsg(clientInfo, {"ip": peerIP, "port": peerPort, "peer": requestedUser, "session": sessionID}, "chat_approved")
                        print(f"[server] chat approved: {clientName} / {requestedUser} (session {sessionID})")
 
                if error is not None:
                    sendMsg(clientInfo, {"text": error}, "reply")
                continue
 
            sendMsg(clientInfo, {"text": "Please enter valid commands /list or /chat"}, "reply")
    except OSError:
        print(clientName + " disconnected")
    finally:
        with clientLock:
            onlineClients[:] = [c for c in onlineClients if c is not clientInfo]
            # if this user leaves mid-chat, free the other user
            partner = clientInfo["partner"]
            if partner is not None:
                partner["partner"] = None
                partner["session"] = None
                clientInfo["partner"] = None
                clientInfo["session"] = None
        clientSocket.close()


def loadPublicKey(name: str):
    file = f"keys/{name.lower()}_public.pem"
    with open(file, "rb") as keyFile:
        pubKey = serialization.load_pem_public_key(keyFile.read())
    return pubKey


def sigCheck(clientSigBytes, verifySig, clientPubKey):
    try:
        clientPubKey.verify(
            clientSigBytes,
            verifySig,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("Signature is valid.")
        return True
    
    except InvalidSignature:
        print("Signature is invalid.")
        return False


def server():
    host = '127.0.0.1'
    port = 5001

    serverSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    serverSocket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    serverSocket.bind((host, port))
    serverSocket.listen(5)

    try: 
        while True:
            clientSocket, address = serverSocket.accept()
            thread = threading.Thread(target=handelClient, args=(clientSocket, address), daemon=True)
            thread.start()
    except KeyboardInterrupt:
        print("server shutdown")
    finally:
        serverSocket.close()



if __name__ == '__main__':
    server()