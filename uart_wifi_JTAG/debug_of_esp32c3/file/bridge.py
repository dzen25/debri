#!/usr/bin/env python3
# Держит ОДНО TCP-соединение с UART-мостом ESP32-C3 и разводит его на два файла:
#   console.log - всё, что пришло с платы, дописывается непрерывно (наш out.log);
#   cmd.fifo    - что в него напишут, уходит в плату.
# Почему демон, а не nc на каждую команду: мост принимает одного TCP-клиента, и
# переподключение на каждую команду теряет вывод между ними, в том числе
# загрузочный, который и нужен целиком.
import socket, threading, sys, os, time

IP, PORT = sys.argv[1], int(sys.argv[2])
# Каталог журнала и fifo. По умолчанию — рядом со скриптом, но копия,
# лежащая в репозитории, не должна сорить журналами в дереве проекта,
# поэтому путь переопределяется: PSYCH_CONSOLE_DIR=/куда/писать.
base = os.environ.get("PSYCH_CONSOLE_DIR") or os.path.dirname(os.path.abspath(__file__))
os.makedirs(base, exist_ok=True)
log = os.path.join(base, "console.log")
fifo = os.path.join(base, "cmd.fifo")
tslog = os.path.join(base, "console.ts.log")
ts_buf = b""
if not os.path.exists(fifo):
    os.mkfifo(fifo)


def note(text):
    with open(log, "ab") as f:
        f.write(("\n--- [bridge] %s %s ---\n" % (text, time.strftime("%F %T"))).encode())
        f.flush()


def connect():
    while True:
        try:
            s = socket.create_connection((IP, PORT), timeout=10)
            s.settimeout(None)
            # KEEPALIVE ОБЯЗАТЕЛЕН. Без него смерть шлюза (обесточили ESP)
            # не замечается вовсе: сокет остаётся ESTAB, recv молча ждёт
            # вечно, и ВСЁ, что плата печатает, уходит в никуда. Именно так
            # 2026-11-08 потерялся весь лог загрузки — обрыв обнаружился
            # только когда мы сами попробовали ПИСАТЬ и получили RST.
            # 30с тишины + 3 пробы по 10с => разрыв виден максимум за минуту.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
                if hasattr(socket, opt):
                    s.setsockopt(socket.IPPROTO_TCP, getattr(socket, opt), val)
            note("соединение установлено")
            return s
        except OSError as e:
            note("нет связи (%s), повтор через 3с" % e)
            time.sleep(3)


sock = connect()
lock = threading.Lock()


def reader():
    global sock
    while True:
        try:
            d = sock.recv(4096)
        except OSError:
            d = b""
        if not d:
            with lock:
                try:
                    sock.close()
                except OSError:
                    pass
                sock = connect()
            continue
        with open(log, "ab") as f:
            f.write(d)
            f.flush()
        # ВТОРАЯ копия лога, с отметкой времени на каждой строке. Нужна,
        # чтобы можно было ИЗМЕРИТЬ, а не предполагать: сколько прошло от
        # зависания до самоперезагрузки (PM_WDOG взведён на 12с), сколько
        # длился сброс шины и т.п. Основной console.log остаётся сырым,
        # иначе отметки ломали бы grep по многострочным сообщениям.
        global ts_buf
        ts_buf += d
        while b"\n" in ts_buf:
            line, ts_buf = ts_buf.split(b"\n", 1)
            stamp = time.strftime("%H:%M:%S") + (".%03d " % (int(time.time() * 1000) % 1000))
            with open(tslog, "ab") as f:
                f.write(stamp.encode() + line + b"\n")
                f.flush()


threading.Thread(target=reader, daemon=True).start()

# Одна строка из fifo = одна строка в плату. Открываем в цикле, потому что
# FIFO закрывается после каждого писателя.
while True:
    with open(fifo, "rb") as f:
        for line in f:
            with lock:
                try:
                    sock.sendall(line.rstrip(b"\n") + b"\r")
                except OSError:
                    pass
