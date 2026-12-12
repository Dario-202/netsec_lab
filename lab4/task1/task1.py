from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Handle_Value_Notification
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
packets = rdpcap(str(BASE_DIR / "capture-7.pcap"))


fragments = {}

for packet in packets:

    if BTLE not in packet:
        continue

    if packet[BTLE].access_addr != 0x2ab08576:
        continue

    if ATT_Handle_Value_Notification not in packet:
        continue

    notification = packet[ATT_Handle_Value_Notification]

    if notification.gatt_handle != 0x002d:
        continue

    value = notification.value

    seq = int.from_bytes(value[:2], "little")
    text = value[2:]

    fragments[seq] = text

log = b"".join(fragments[i] for i in sorted(fragments))
log = log.decode("utf-8")

print(log)

flag = re.search(r"netsec\{[^}]+\}", log)

if flag:
    print("FLAG:", flag.group())