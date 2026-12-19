import socket, sys, time

PORT = int(sys.argv[1])
fails = 0

def conn():
    s = socket.create_connection(("127.0.0.1", PORT), timeout=2)
    return s

def recv_all(s):
    out = b""
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            out += d
    except socket.timeout:
        pass
    except ConnectionResetError:
        pass   # daemon closed with our unread bytes queued -> RST
    return out

def check(name, got, want):
    global fails
    ok = got == want
    if not ok:
        fails += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"\n   got={got[:80]!r}... len={len(got)}\n  want={want[:80]!r}... len={len(want)}"))

# 1. basic
s = conn(); s.sendall(b"hello\n"); s.shutdown(socket.SHUT_WR)
check("basic hello", recv_all(s), b"HELLO\n"); s.close()

# 2. several lines in one send
s = conn(); s.sendall(b"a b\nmixed CaSe 123!\n"); s.shutdown(socket.SHUT_WR)
check("two lines one send", recv_all(s), b"A B\nMIXED CASE 123!\n"); s.close()

# 3. one line split across sends
s = conn(); s.sendall(b"hel"); time.sleep(0.1); s.sendall(b"lo wor"); time.sleep(0.1); s.sendall(b"ld\n")
s.shutdown(socket.SHUT_WR)
check("line split across sends", recv_all(s), b"HELLO WORLD\n"); s.close()

# 4. exactly 1024 bytes + newline is accepted
line = b"x" * 1024 + b"\n"
s = conn(); s.sendall(line); s.shutdown(socket.SHUT_WR)
check("1024-byte line accepted", recv_all(s), line.upper()); s.close()

# 5. 1025 bytes without newline -> closed, no reply
s = conn(); s.sendall(b"y" * 1025 + b"\nafter\n")
check("1025-byte line closes connection", recv_all(s), b""); s.close()

# 6. good line then overlong line: first answered, then closed
s = conn(); s.sendall(b"ok\n"); first = s.recv(100)
s.sendall(b"z" * 2000)
check("good line then overlong", first + recv_all(s), b"OK\n"); s.close()

# 7. unterminated tail at EOF
s = conn(); s.sendall(b"tail"); s.shutdown(socket.SHUT_WR)
check("tail at EOF", recv_all(s), b"TAIL"); s.close()

# 8. daemon still alive for a later client
s = conn(); s.sendall(b"still alive\n"); s.shutdown(socket.SHUT_WR)
check("serves next client", recv_all(s), b"STILL ALIVE\n"); s.close()

print(f"\n{fails} failure(s)")
sys.exit(1 if fails else 0)
