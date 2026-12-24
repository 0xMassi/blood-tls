import os
import socket
import sys
import threading
import time

port, host, target, count = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
lock = threading.Lock()


def pump(source, sink, label, number):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            with lock:
                print(number, label, data.hex(), flush=True)
            sink.sendall(data)
    except OSError:
        pass
    for end in (source, sink):
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


server = socket.create_server(("127.0.0.1", port))
deadline = threading.Timer(65, os._exit, (1,))
deadline.daemon = True
deadline.start()
threads = []
for number in range(count):
    client, _ = server.accept()
    time.sleep(float(os.environ.get("DELAY", 0)))
    try:
        upstream = socket.create_connection((host, target))
    except OSError:
        client.close()
        continue
    for pair in ((client, upstream, "client"), (upstream, client, "server")):
        thread = threading.Thread(target=pump, args=(*pair, number))
        thread.start()
        threads.append(thread)
for thread in threads:
    thread.join()
