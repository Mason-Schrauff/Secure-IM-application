import socket
import threading
import base64
import json
import struct
import queue
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
from securechannel import SecureChannel

peer = None     # socket of current chat peer
activeSession = None   # sessionID with the current chat peer
activeChannel = None   # SecureChannel with the current chat peer
peerLock = threading.Lock()

serverConn = None                 # socket to server
serverChan = None                 # SecureChannel with the server (has its own send lock)

replyQueue = queue.Queue()        # Server replies for the main thread

pendingSessions = {} # session IDs server told us about for chats we were asked to join
sessionCond = threading.Condition()

clientName = None

# publicly agreed upon diffie hellman values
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

params = dh.DHParameterNumbers(P, G).parameters()

userPrivKey = None


def releaseChat(sessionID):
    # tell the server this chat is over so both users stop being marked busy.
    try:
        serverChan.send(serverConn, f"/endchat {sessionID}".encode(), "command")
    except OSError:
        pass


def closeSocket(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def recvLine(sock, limit=8192):
    # read one newline-terminated message without reading past it
    # prevents chat messages that follow the handshake
    data = b""
    while len(data) < limit:
        ch = sock.recv(1)
        if not ch:
            break
        if ch == b"\n":
            return data
        data += ch
    raise ValueError("incomplete handshake message")


def signedJson(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def buildHello(sessionID, myPrivDH):
    # (name, session, DH public key) signed with long-term RSA key.
    pubDHBytes = myPrivDH.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    body = {"name": clientName, "session": sessionID, "pubDH": b64(pubDHBytes)}
    signature = signMsg(signedJson(body), userPrivKey)
    return json.dumps({**body, "signature": b64(signature)}).encode() + b"\n"


def verifyHello(hello, expectedName, expectedSession):
    # check if message is from the intended user for this session
    if hello["name"] != expectedName or hello["session"] != expectedSession:
        raise ValueError("unexpected peer or session")
    body = {
        "name": hello["name"], 
        "session": hello["session"], 
        "pubDH": hello["pubDH"]
    }
    if not sigCheck(base64.b64decode(hello["signature"]), signedJson(body), loadPublicKey(expectedName)):
        raise ValueError("invalid signature")
    return serialization.load_pem_public_key(base64.b64decode(hello["pubDH"]))


def makeChannel(myPrivDH, peerPubDH, sessionID, isInitiator, selfName, peerName):
    # the DH secret goes into a SecureChannel, tied to this session ID and these two users
    sharedDH = myPrivDH.exchange(peerPubDH)
    return SecureChannel(sharedDH, sessionID.encode(), sessionID, isInitiator, selfName, peerName)


def serverListener(reader):
    # reads everything the server sends. session notices are handled here
    # anything else is a reply to a command and goes to main thread
    try:
        while True:
            try:
                msgType, data = serverChan.recv(reader)
            except ValueError as e:
                # forged, modified or replayed frame: discard it and keep the connection
                print(f"[client] Rejected a message claiming to be from the server: {e}")
                continue
            if serverChan.lastGap:
                print(f"[client] Warning: {serverChan.lastGap} message(s) from the server were lost")
            try:
                msg = json.loads(data)
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
 
            if msgType == "session": # session
                try:
                    with sessionCond:
                        pendingSessions[msg["session"]] = msg["peer"]
                        sessionCond.notify_all()
                except KeyError:
                    continue
            else:
                replyQueue.put((msgType, msg))
    except OSError:
        pass
    finally:
        replyQueue.put(None)


def peerChat(peerSocket, peerName, sessionID, chan):
    global peer, activeSession, activeChannel

    reader = peerSocket.makefile("rb")
    try:
        while True:
            try:
                msgType, data = chan.recv(reader)
            except ValueError as e:
                # forged, modified or replayed frame: discard it, the chat continues
                print(f"[client] Rejected a message claiming to be from {peerName}: {e}")
                continue
            if chan.lastGap:
                print(f"[client] Warning: {chan.lastGap} message(s) from {peerName} were lost")
            print(f"[{peerName}] {data.decode(errors='replace')}")
    except OSError:
        pass
    finally:
        with peerLock:
            wasActive = peer is peerSocket
            if wasActive:
                peer = None
                activeSession = None
                activeChannel = None
        closeSocket(peerSocket)
        reader.close()
        print(f"[client] Chat with {peerName} has ended")
        if wasActive:
            releaseChat(sessionID)


def acceptPeer(chatSocket):
    global peer, activeSession, activeChannel
    while True:
        try:
            peerSocket, address = chatSocket.accept()
        except OSError:
            break

        try:
            peerSocket.settimeout(5)   # prevent silent connection from stalling accept loop

            hello = json.loads(recvLine(peerSocket))
            peerName = hello["name"]
            sessionID = hello["session"]

            # accept only if the server told us about this session and caller
            with sessionCond:
                known = sessionCond.wait_for(lambda: pendingSessions.get(sessionID) == peerName, timeout=5)
                if known:
                    del pendingSessions[sessionID]
            if not known:
                raise ValueError("unknown session")

            # verify the caller signature then do DH exchange
            peerPubDH = verifyHello(hello, peerName, sessionID)
            myPrivDH = params.generate_private_key()
            chan = makeChannel(myPrivDH, peerPubDH, sessionID, False, clientName, peerName)
            reply = buildHello(sessionID, myPrivDH)

            # protects an active chat from an unexpected direct connection.
            with peerLock:
                if peer is not None:
                    raise ValueError("already in a chat")
                peer = peerSocket
                activeSession = sessionID
                activeChannel = chan

            try:
                peerSocket.sendall(reply)
            except OSError:
                with peerLock:
                    if peer is peerSocket:
                        peer = None
                        activeSession = None
                        activeChannel = None
                raise

            peerSocket.settimeout(None)
        except (OSError, ValueError, KeyError, TypeError):
            peerSocket.close()
            continue

        print(f"[client] Chat started with {peerName} (session {sessionID}), type /endchat to terminate session")
        thread = threading.Thread(target=peerChat, args=(peerSocket, peerName, sessionID, chan), daemon=True)
        thread.start()


def peerConnection(peerIP, peerPort, peerName, sessionID):
    global peer, activeSession, activeChannel

    peerSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    peerSocket.settimeout(5)

    myPrivDH = params.generate_private_key()

    try:
        peerSocket.connect((peerIP, peerPort))
        peerSocket.sendall(buildHello(sessionID, myPrivDH))

        # reply must come from the intended peer for this session and be correctly signed
        reply = json.loads(recvLine(peerSocket))
        peerPubDH = verifyHello(reply, peerName, sessionID)
        chan = makeChannel(myPrivDH, peerPubDH, sessionID, True, clientName, peerName)

        peerSocket.settimeout(None)
    except (OSError, ValueError, KeyError, TypeError):
        print(f"[client] Couldn't establish secure chat with {peerName}")
        peerSocket.close()
        releaseChat(sessionID)   # server already marked client busy so undo it
        return

    with peerLock:
        peer = peerSocket
        activeSession = sessionID
        activeChannel = chan

    print(f"[client] Chat started with {peerName} (session {sessionID}), type /endchat to terminate session.")
    thread = threading.Thread(target=peerChat, args=(peerSocket, peerName, sessionID, chan), daemon=True)
    thread.start()


def loadPrivateKey(name: str):
    file = f"keys/{name.lower()}_private.pem"
    with open(file, "rb") as keyFile:
        privKey = serialization.load_pem_private_key(keyFile.read(), password=None)
    return privKey


def loadPublicKey(name: str):
    file = f"keys/{name.lower()}_public.pem"
    with open(file, "rb") as keyFile:
        pubKey = serialization.load_pem_public_key(keyFile.read())
    return pubKey


def signMsg(message, privKey):
    signedMsg = privKey.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return signedMsg


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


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


def client():
    global serverConn, serverChan, P, G, params, userPrivKey, clientName

    host = '127.0.0.1'
    serverport = 5001
    clientport = 0

    clientName = input("[client] Please enter your name. Use /quit to exit the client: ").strip()

    # load public and private key of user
    userPrivKey = loadPrivateKey(clientName)

    clientSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    clientSocket.connect((host, serverport)) #connect to server
    serverConn = clientSocket

    chatSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    chatSocket.bind((host, clientport)) #socket for client-to-client communication
    chatSocket.listen(1)
    chatPort = chatSocket.getsockname()[1] # port number for client-to-client communication
    thread = threading.Thread(target=acceptPeer, args=(chatSocket,), daemon=True)
    thread.start()

    dhForServer = params.generate_private_key()

    # receive challenge from server

    serverChallenge = int(clientSocket.recv(1024).decode())

    # send over signed message (name, listenport, DHkey, challenge, signature)
    pubDHBytes = dhForServer.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    message = {
        "sender": clientName,
        "port": chatPort,
        "pubDH": b64(pubDHBytes),
        "challenge": serverChallenge,
    }

    signedMessage = signMsg(json.dumps(message, sort_keys=True, separators=(",", ":")).encode(), userPrivKey)

    handShake = {
        "sender": clientName,
        "port": chatPort,
        "pubDH": b64(pubDHBytes),
        "challenge": serverChallenge,
        "signature": b64(signedMessage)
    }

    clientSocket.sendall(json.dumps(handShake).encode() + b"\n")

    reader = clientSocket.makefile("rb")

    # recieve serverDHkey and create sharedDHkey

    serverDHKeyBytes = base64.b64decode(reader.readline().strip())

    pubDH = serialization.load_pem_public_key(serverDHKeyBytes)

    sharedDH = dhForServer.exchange(pubDH)

    # everything from here on goes through the secure channel
    serverChan = SecureChannel(sharedDH, str(serverChallenge).encode(), f"server-{serverChallenge}", True, clientName, "server")

    # the first message from the server proves it derived the same keys
    try:
        msgType, data = serverChan.recv(reader)
        servMSG = json.loads(data)
    except (OSError, ValueError):
        print("[client] Secure connection to the server could not be established.")
        clientSocket.close()
        chatSocket.close()
        return

    print('[server] ' + servMSG["text"])

    threading.Thread(target=serverListener, args=(reader,), daemon=True).start()

    while True:

        message = input().strip()

        if not message:
            continue

        command = message.lower().split()[0]

        with peerLock:
            p = peer
            pName = activeSession
            pChan = activeChannel

        #  in a chat, nothing reaches the server except the end of chat notice
        if p:
            if command == '/quit':
                closeSocket(p)
                break

            if command == '/endchat':
                # tell the server, then close the socket
                releaseChat(pName)
                closeSocket(p)
            elif message.startswith('/'):
                print("[client] Only /endchat is available during a chat.")
            else:
                try:
                    pChan.send(p, message.encode(), "chat")
                except OSError:
                    print("[client] Peer connection error.")
            continue

        # not in a chat
        if command == '/quit':
            break

        if command == '/endchat':
            print("[client] You are not currently in a chat.")
            continue

        if command == '/chat':
            chatRequest = message.split()
            if len(chatRequest) < 2:
                print("[client] Wrong command format. Type /chat username.")
                continue
            if chatRequest[1] == clientName:
                print("[client] Can't initiate chat with yourself.")
                continue

        try:
            serverChan.send(serverConn, message.encode(), "command")
        except OSError:
            print("[client] Lost connection to the server.")
            break

        item = replyQueue.get()
        if item is None:
            print("[client] Lost connection to the server.")
            break
 
        msgType, serverMsg = item
        if msgType == "chat_approved":
            peerConnection(serverMsg["ip"], serverMsg["port"], serverMsg["peer"], serverMsg["session"])
        else:
            print('[server] ' + serverMsg.get("text", ""))

    clientSocket.close()
    chatSocket.close()


if __name__ == '__main__':
    client()