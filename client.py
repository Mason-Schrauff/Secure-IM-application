import socket
import threading
import base64
import json
import queue
import time
import random
import collections
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.exceptions import InvalidSignature
from securechannel import SecureChannel
 
MTD_WINDOW = 5.0                  # seconds over which bad events are counted
MTD_BAD_LIMIT = 5                 # this many bad events inside the window = abnormal 
MTD_COOLDOWN = 10.0               # minimum seconds between migrations
MTD_HANDOVER_TIMEOUT = 5.0        # how long a migration may take before its abandoned
MTD_PORT_RANGE = (20000, 60000)   # new listening ports are chosen at random
HANDSHAKE_TIMEOUT = 3.0           # an incoming connection must finish its handshake in this time
MAX_PENDING_HANDSHAKES = 8        # at most this many incoming handshakes at once
LISTEN_BACKLOG = 16

peer = None            # socket of current chat peer
activeSession = None   # sessionID with the current chat peer
activeChannel = None   # SecureChannel with the current chat peer
activePeerName = None  # name of the current chat peer
peerLock = threading.Lock()

listener = None                   # the listening socket peers connect to
listenerLock = threading.Lock()

serverConn = None                 # socket to server
serverChan = None                 # SecureChannel with the server (has its own send lock)

replyQueue = queue.Queue()        # Server replies for the main thread

pendingSessions = {} # session IDs server told us about for chats we were asked to join
sessionCond = threading.Condition()

clientName = None

badTimes = collections.deque()    # timestamps of recent bad events at the endpoint
migrating = False
lastMigration = time.monotonic() - MTD_COOLDOWN
badLock = threading.Lock()

pendingServerPort = None          # new port the server hasn't been told yet
portLock = threading.Lock()

handshakeSlots = threading.BoundedSemaphore(MAX_PENDING_HANDSHAKES)

host = '127.0.0.1'
serverport = int(os.environ.get("IM_SERVER_PORT", 5001))
clientport = int(os.environ.get("IM_LISTEN_PORT", 0))
advertisePort = int(os.environ.get("IM_ADVERTISE_PORT", 0))   # port registered with the server
REPLY_TIMEOUT = float(os.environ.get("IM_REPLY_TIMEOUT", 10))  # how long to wait for the server's answer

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


# moving target defense
def newListener(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name != "nt":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        s.listen(LISTEN_BACKLOG)
        s.settimeout(1.0)    # accept() wakes up regularly so acceptPeer notices a replaced listener
    except OSError:
        s.close()
        raise
    return s


def newRandomListener():
    # the successor endpoint is a random port, not "old port + 1" or whatever the OS hands out next
    for _ in range(50):
        try:
            return newListener(random.randint(*MTD_PORT_RANGE))
        except OSError:
            continue
    raise OSError("no free port")


def swapListener(fresh):
    global listener
    with listenerLock:
        old, listener = listener, fresh
    if old is not None:
        closeSocket(old)     # the old endpoint stops answering


def recordBad(reason):
    # every bad event at the endpoint lands here
    global migrating
    now = time.monotonic()
    with badLock:
        badTimes.append(now)
        while badTimes and now - badTimes[0] > MTD_WINDOW:
            badTimes.popleft()
        trigger = (len(badTimes) >= MTD_BAD_LIMIT and not migrating and now - lastMigration >= MTD_COOLDOWN)
        if trigger:
            migrating = True
            count = len(badTimes)
            badTimes.clear()
    if trigger:
        print(f"[client] Abnormal activity at this endpoint ({count} bad events within {MTD_WINDOW:g}s, last: {reason}), migrating")
        threading.Thread(target=migrate, daemon=True).start()


def adoptConnection(expectedOld, newSock, newReader, peerName, sessionID, chan):
    # switch the chat over to newSock, but only if the chat we meant to move is still the active one
    global peer
    with peerLock:
        stillActive = peer is expectedOld
        if stillActive:
            peer = newSock
    if not stillActive:
        newReader.close()
        closeSocket(newSock)
        return False
    threading.Thread(target=peerChat, args=(newSock, peerName, sessionID, chan, newReader), daemon=True).start()
    closeSocket(expectedOld)     # the old connection no longer carries the conversation
    return True


def handOver(fresh, oldSock, chan, sessionID, peerName, port):
    # announce the new endpoint over the protected chat connection,
    # wait for peer to msg it and prove that it is the same session
    try:
        chan.send(oldSock, str(port).encode(), "migration")
    except OSError:
        return False

    deadline = time.monotonic() + MTD_HANDOVER_TIMEOUT
    newSock = newReader = None
    while newSock is None and time.monotonic() < deadline:
        try:
            cand, _ = fresh.accept()
        except socket.timeout:
            continue
        except OSError:
            return False
        cand.settimeout(max(0.5, deadline - time.monotonic()))
        reader = cand.makefile("rb")
        try:
            msgType, _ = chan.recv(reader)
            if msgType != "resume":
                raise ValueError("unexpected message")
            chan.send(cand, b"", "resume")
            cand.settimeout(None)
            newSock, newReader = cand, reader
        except (OSError, ValueError):
            reader.close()
            cand.close()

    if newSock is None:
        return False
    if not adoptConnection(oldSock, newSock, newReader, peerName, sessionID, chan):
        return False
    swapListener(fresh)
    return True


def followMigration(oldSock, peerName, sessionID, chan, portData):
    # peer announced a new endpoint: send msg to it, prove we belong to the session, and move the chat over
    # On any failure, stay
    try:
        port = int(portData.decode())
        if not 1024 <= port <= 65535:
            raise ValueError("bad port")
        ip = oldSock.getpeername()[0]
    except (ValueError, OSError):
        return

    newSock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    newSock.settimeout(MTD_HANDOVER_TIMEOUT)
    reader = None
    try:
        newSock.connect((ip, port))
        chan.send(newSock, b"", "resume")
        reader = newSock.makefile("rb")
        msgType, _ = chan.recv(reader)
        if msgType != "resume":
            raise ValueError("unexpected message")
        newSock.settimeout(None)
    except (OSError, ValueError):
        print(f"[client] Could not follow {peerName} to its new endpoint")
        if reader is not None:
            reader.close()
        newSock.close()
        return

    if adoptConnection(oldSock, newSock, reader, peerName, sessionID, chan):
        print(f"[client] {peerName} moved to a new endpoint")


def migrate():
    global migrating, lastMigration
    try:
        fresh = newRandomListener()
        port = fresh.getsockname()[1]
        with peerLock:
            p, chan, sessionID, peerName = peer, activeChannel, activeSession, activePeerName
 
        if p is None:
            # idle: just move the listener and tell the server
            swapListener(fresh)
            serverChan.send(serverConn, str(port).encode(), "migration")
            print(f"[client] Now listening for peers on port {port}")
        elif handOver(fresh, p, chan, sessionID, peerName, port):
            # the server keeps the directory current at once; it only gives a port out to someone
            # who asks for a FREE user, so a busy user's endpoint is not revealed
            serverChan.send(serverConn, str(port).encode(), "migration")
            print(f"[client] Chat with {peerName} moved, now listening on port {port}")
        else:
            closeSocket(fresh)
            print("[client] Migration did not complete, staying on the current endpoint")
    except OSError as e:
        print(f"[client] Migration failed: {e}")
    finally:
        with badLock:
            migrating = False
            lastMigration = time.monotonic()
            badTimes.clear()


# ------------------------------------------------------------------

def releaseChat(sessionID):
    # tell the server this chat is over so both users stop being marked busy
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


def buildHello(sessionID, myPrivDH):
    # (name, session, DH public key) signed with long-term RSA key.
    pubDHBytes = myPrivDH.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    body = {"name": clientName, "session": sessionID, "pubDH": b64(pubDHBytes)}
    signature = signMsg(json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), userPrivKey)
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
    if not sigCheck(base64.b64decode(hello["signature"]), json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), loadPublicKey(expectedName)):
        raise ValueError("invalid signature")

    print(f"AUTH  {expectedName}: RSA-PSS signature over (name, session, DH public value) verifies, session {expectedSession[:8]}...", flush=True)

    return serialization.load_pem_public_key(base64.b64decode(hello["pubDH"]))


def makeChannel(myPrivDH, peerPubDH, sessionID, isInitiator, selfName, peerName):
    # the DH secret goes into a SecureChannel, tied to this session ID and these two users
    sharedDH = myPrivDH.exchange(peerPubDH)

    print(f"KEYS  session {sessionID[:8]}...: DH shared secret with {peerName} -> 4 channel keys (HKDF-SHA256, bound to the session ID)", flush=True)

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


def peerChat(peerSocket, peerName, sessionID, chan, reader=None):
    global peer, activeSession, activeChannel, activePeerName

    if reader is None:
        reader = peerSocket.makefile("rb")
    try:
        while True:
            try:
                msgType, data = chan.recv(reader)
            except ValueError as e:
                # forged, modified or replayed frame: discard it, the chat continues
                print(f"[client] Rejected a message claiming to be from {peerName}: {e}")
                recordBad("rejected frame")
                continue
            if chan.lastGap:
                print(f"[client] Warning: {chan.lastGap} message(s) from {peerName} were lost")

            if msgType == "migration":
                threading.Thread(target=followMigration, args=(peerSocket, peerName, sessionID, chan, data), daemon=True).start()
            elif msgType == "chat":
                print(f"[{peerName}] {data.decode(errors='replace')}")
    except OSError:
        pass
    finally:
        with peerLock:
            wasActive = peer is peerSocket    # False if the chat moved to another connection
            if wasActive:
                peer = None
                activeSession = None
                activeChannel = None
                activePeerName = None
        closeSocket(peerSocket)
        reader.close()
        if wasActive:
            print(f"[client] Chat with {peerName} has ended")
            releaseChat(sessionID)


def acceptPeer():
    while True:
        with listenerLock:
            sock = listener
        if sock is None:
            break                       # client is shutting down

        try:
            peerSocket, address = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            with listenerLock:
                replaced = listener is not sock
            if replaced:
                continue                # migrated: carry on with the new listener
            break

        # each connection gets its own thread
        if not handshakeSlots.acquire(blocking=False):
            peerSocket.close()
            recordBad("too many pending connections")
            continue
        threading.Thread(target=handleIncoming, args=(peerSocket,), daemon=True).start()


def handleIncoming(peerSocket):
    global peer, activeSession, activeChannel, activePeerName

    try:
        try:
            peerSocket.settimeout(HANDSHAKE_TIMEOUT)

            hello = json.loads(recvLine(peerSocket))
            peerName = hello["name"]
            sessionID = hello["session"]

            # accept only if the server told us about this session and caller
            with sessionCond:
                known = sessionCond.wait_for(lambda: pendingSessions.get(sessionID) == peerName, timeout=HANDSHAKE_TIMEOUT)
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
                activePeerName = peerName

            try:
                peerSocket.sendall(reply)
            except OSError:
                with peerLock:
                    if peer is peerSocket:
                        peer = None
                        activeSession = None
                        activeChannel = None
                        activePeerName = None
                raise

            peerSocket.settimeout(None)
        except (OSError, ValueError, KeyError, TypeError):
            peerSocket.close()
            recordBad("failed handshake")
            return
    finally:
        handshakeSlots.release()

    print(f"[client] Chat started with {peerName} (session {sessionID}), type /endchat to terminate session")
    threading.Thread(target=peerChat, args=(peerSocket, peerName, sessionID, chan), daemon=True).start()


def peerConnection(peerIP, peerPort, peerName, sessionID):
    global peer, activeSession, activeChannel, activePeerName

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
        activePeerName = peerName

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
    global serverConn, serverChan, P, G, params, userPrivKey, clientName, listener

    clientName = input("[client] Please enter your name. Use /quit to exit the client: ").strip()

    # load public and private key of user
    userPrivKey = loadPrivateKey(clientName)

    clientSocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    clientSocket.connect((host, serverport)) #connect to server
    serverConn = clientSocket

    listener = newListener(clientport)    # socket for client-to-client communication
    chatPort = listener.getsockname()[1]  # port number for client-to-client communication
    print(f"[client] Listening for peers on port {chatPort}")
    thread = threading.Thread(target=acceptPeer, args=(), daemon=True)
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
    print(f"KEYS  server: DH shared secret -> 4 channel keys (HKDF-SHA256, salt = the challenge)", flush=True)

    # the first message from the server proves it derived the same keys
    try:
        msgType, data = serverChan.recv(reader)
        servMSG = json.loads(data)
    except (OSError, ValueError):
        print("[client] Secure connection to the server could not be established.")
        clientSocket.close()
        swapListener(None)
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
                for attempt in range(2):
                    try:
                        pChan.send(p, message.encode(), "chat")
                        break
                    except OSError:
                        # the chat may have just moved to a new connection: look again
                        time.sleep(0.3)
                        with peerLock:
                            p, pChan = peer, activeChannel
                        if p is None:
                            break
                else:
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
    swapListener(None)


if __name__ == '__main__':
    client()