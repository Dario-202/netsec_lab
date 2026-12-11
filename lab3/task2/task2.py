from pathlib import Path
from scapy.all import PcapReader, Dot11CCMP
import re

BASE_DIR = Path(__file__).parent

packets = {}

packets = {}

with PcapReader(str(BASE_DIR / "capture-7.pcap")) as pcap:
    for i, packet in enumerate(pcap, start=1):
        if i in (190, 385):
            packets[i] = packet[Dot11CCMP].data

        if i == 385:
            break

c1 = packets[190][48:-8]
c2 = packets[385][48:-8]

print("C1 payload length:", len(c1))
print("C2 payload length:", len(c2))

plaintext = (BASE_DIR / "expense-form.txt").read_bytes()
print("Known plaintext length:", len(plaintext))

assert len(c1) == len(plaintext)
assert len(c2) <= len(plaintext)

xor = bytes(
    a ^ b for a, b in zip(c1, c2)
)

decrypted = bytes(
    a ^ b for a, b in zip(xor, plaintext)
)

print("\nDecrypted message:")
print(decrypted.decode("utf-8"))

flag = re.search(rb"netsec\{[^}]+\}", decrypted)

if flag:
    print("\nFlag:", flag.group().decode())