"""Tests of the secure transport channel (DES + HMAC + sequence numbers)."""

import socket
import struct

import pytest

from stma.common.crypto_utils import random_bytes
from stma.common.protocol import (ProtocolError, SecureChannel, derive_transport_keys,
                                  recv_frame, send_frame)


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    master, cn, sn = random_bytes(40), random_bytes(16), random_bytes(16)
    des_key, mac_key = derive_transport_keys(master, cn, sn)
    client = SecureChannel(a, des_key, mac_key, is_client=True)
    server = SecureChannel(b, des_key, mac_key, is_client=False)
    yield client, server, a, b
    a.close()
    b.close()


def test_roundtrip(pair):
    client, server, *_ = pair
    client.send({"type": "PING", "n": 1})
    client.send({"type": "PING", "n": 2})
    assert server.recv() == {"type": "PING", "n": 1}
    assert server.recv() == {"type": "PING", "n": 2}
    server.send({"ok": True})
    assert client.recv() == {"ok": True}


def test_payload_is_encrypted_on_the_wire():
    a, b = socket.socketpair()
    des_key, mac_key = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    SecureChannel(a, des_key, mac_key, True).send({"password": "TopSecret123"})
    raw = recv_frame(b)
    assert b"TopSecret123" not in raw and b"password" not in raw


def test_modified_frame_rejected():
    a, b = socket.socketpair()
    des_key, mac_key = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    sender = SecureChannel(a, des_key, mac_key, True)
    receiver_raw = b
    sender.send({"grade": "F"})
    frame = bytearray(recv_frame(receiver_raw))
    frame[-1] ^= 0xFF                                      # tamper with ciphertext
    c, d = socket.socketpair()
    send_frame(c, bytes(frame))
    with pytest.raises(ProtocolError, match="HMAC"):
        SecureChannel(d, des_key, mac_key, False).recv()


def test_replay_rejected():
    a, b = socket.socketpair()
    des_key, mac_key = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    SecureChannel(a, des_key, mac_key, True).send({"type": "SEND_MESSAGE"})
    frame = recv_frame(b)
    c, d = socket.socketpair()
    send_frame(c, frame)
    send_frame(c, frame)                                   # attacker replays the frame
    server = SecureChannel(d, des_key, mac_key, False)
    assert server.recv()["type"] == "SEND_MESSAGE"
    with pytest.raises(ProtocolError, match="replay"):
        server.recv()


def test_reflection_rejected():
    a, b = socket.socketpair()
    des_key, mac_key = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    SecureChannel(a, des_key, mac_key, is_client=False).send({"x": 1})   # server->client frame
    frame = recv_frame(b)
    c, d = socket.socketpair()
    send_frame(c, frame)
    with pytest.raises(ProtocolError, match="reflected"):
        SecureChannel(d, des_key, mac_key, is_client=False).recv()        # sent back to server


def test_wrong_key_rejected():
    a, b = socket.socketpair()
    k1 = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    k2 = derive_transport_keys(random_bytes(40), b"c" * 16, b"s" * 16)
    SecureChannel(a, *k1, True).send({"x": 1})
    with pytest.raises(ProtocolError):
        SecureChannel(b, *k2, False).recv()


def test_oversized_frame_rejected():
    a, b = socket.socketpair()
    a.sendall(struct.pack(">I", 1 << 30))
    with pytest.raises(ProtocolError):
        recv_frame(b)
