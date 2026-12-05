import base64
import hashlib
import hmac
import json
import threading
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAX_LINE = 65536      # refuse absurd frame sizes
FIELDS = {"type", "session", "sender", "seq", "payload", "tag"}


def b64(b):
    return base64.b64encode(b).decode()


def canonical(obj):
    # The tag is computed over these exact bytes
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class SecureChannel:
    """
    Protects one connection using only HMAC-SHA256

    Each message is one line of JSON:
      {"type": 0, "session": "...", "sender": "alice", "seq": 5, "payload": "<ciphertext>", "tag": "<base64>"}

      - confidentiality: payload = plaintext XOR keystream, keystream block j = HMAC(encKey, seq || j)
      - integrity: tag = HMAC(macKey, canonical JSON of every field except the tag), which covers
        type, session, sender, seq and ciphertext
      - freshness: seq must not be below the next expected number (replays and stale frames are
        rejected). Gaps are accepted, because an attacker who modifies or drops one message must not
        be able to wedge the connection; the size of a gap is reported in self.lastGap.

    Four keys come from the DH shared secret: an encryption key and a MAC key for each direction

    sharedDH    : bytes from dh exchange()
    salt        : non-secret value both sides know (server nonce, or session ID), bytes
    session     : session ID string (for client-server, any label both sides agree on)
    isInitiator : True for the side that opened the connection (client / caller)
    selfName    : this endpoint's name (str)
    peerName    : the other endpoint's name (str)
    """

    def __init__(self, sharedDH, salt, session, isInitiator, selfName, peerName):
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=128,
            salt=salt,
            info=b"secure channel keys " + session.encode(),
        ).derive(sharedDH)

        encI2R, macI2R, encR2I, macR2I = (okm[i:i + 32] for i in range(0, 128, 32))
        print(f"ENCRYPT KEYS: {encI2R} and {encR2I}")
        print(f"INTEGRITY KEYS: {macI2R} and {macR2I}")
        if isInitiator:
            self.sendEnc, self.sendMac, self.recvEnc, self.recvMac = encI2R, macI2R, encR2I, macR2I
        else:
            self.sendEnc, self.sendMac, self.recvEnc, self.recvMac = encR2I, macR2I, encI2R, macI2R

        self.session = session
        self.selfName = selfName
        self.peerName = peerName
        self.sendSeq = 0
        self.recvSeq = 0
        self.lastGap = 0                   # messages skipped before the last accepted frame
        self.sendLock = threading.Lock()   # sequence number + send must stay together and in order
        self.recvLock = threading.Lock()   # two readers (old and new connection) can overlap during a migration

    @staticmethod
    def xorStream(key, seq, data):
        # keystream block j = HMAC(key, seq || j), unique per  message
        out = bytearray()
        counter = 0
        while len(out) < len(data):
            out += hmac.new(key, seq.to_bytes(8, "big") + counter.to_bytes(4, "big"), hashlib.sha256).digest()
            counter += 1
        return bytes(a ^ b for a, b in zip(data, out))

    def send(self, sock, plaintext, msgType):
        with self.sendLock:
            seq = self.sendSeq
            self.sendSeq += 1
            frame = {
                "type": msgType,
                "session": self.session,
                "sender": self.selfName,
                "seq": seq,
                "payload": b64(self.xorStream(self.sendEnc, seq, plaintext)),
            }
            frame["tag"] = b64(hmac.new(self.sendMac, canonical(frame), hashlib.sha256).digest())
            print(f"SEND  {self.selfName}->{self.peerName} type={msgType} seq={seq}: {plaintext[:30].decode(errors='replace')!r} "
                   f"encrypted to payload {frame['payload'][:24]}... + HMAC tag {frame['tag'][:10]}...", flush=True)
            sock.sendall(json.dumps(frame).encode() + b"\n")

    def recv(self, reader):
        # returns (msgType, plaintext), raises ValueError for a frame that must be discarded 
        # raises ConnectionError if the peer closed the connection.
        line = reader.readline(MAX_LINE)
        if not line:
            raise ConnectionError("connection closed")
        if not line.endswith(b"\n"):
            #discard rest of the oversized line so stream stays in step
            while True:
                rest = reader.readline(MAX_LINE)
                if not rest or rest.endswith(b"\n"):
                    break
            raise ValueError("frame too long")

        frame = json.loads(line)
        if not isinstance(frame, dict) or set(frame) != FIELDS:
            raise ValueError("malformed frame")

        try:
            tag = base64.b64decode(frame["tag"], validate=True)
            ciphertext = base64.b64decode(frame["payload"], validate=True)
        except TypeError:
            raise ValueError("malformed frame")

        # verify the tag over every other field before trusting/decrypting anything
        signed = {k: frame[k] for k in FIELDS if k != "tag"}
        expected = hmac.new(self.recvMac, canonical(signed), hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("integrity check failed")

        #header must describe this session and our actual peer
        if frame["session"] != self.session or frame["sender"] != self.peerName:
            raise ValueError("wrong session or sender")

        # anything below the next expected number was already seen or is stale
        seq = frame["seq"]
        with self.recvLock:
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < self.recvSeq:
                raise ValueError("replayed or stale message")
            self.lastGap = seq - self.recvSeq
            self.recvSeq = seq + 1

        print(f"RECV  {self.peerName}->{self.selfName} type={frame['type']} seq={seq}: tag verified, session/sender match, fresh"
               + (f" ({self.lastGap} skipped)" if self.lastGap else ""), flush=True)

        return frame["type"], self.xorStream(self.recvEnc, seq, ciphertext)