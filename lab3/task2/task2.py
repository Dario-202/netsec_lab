import re
from collections import defaultdict
from itertools import combinations


FLAG_PREFIX = b"netsec{"
FLAG_REGEX = re.compile(rb"^netsec\{[^\x00-\x20{}]{1,128}\}")
TCP_PAYLOAD_START = 8 + 20 + 20  # LLC/SNAP + IPv4 + TCP (challenge assumption)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def make_crib_index(known: bytes):
    """Index all possible locations of the expected flag prefix in known-text XOR."""
    index = defaultdict(list)
    for pos in range(len(known) - len(FLAG_PREFIX) + 1):
        index[xor(known[pos : pos + len(FLAG_PREFIX)], FLAG_PREFIX)].append(pos)
    return index


def recover_flag(xored_ciphertexts: bytes, known: bytes, crib_index):
    """Scan for file bytes overlapping a flag in the other ciphertext."""
    last_start = len(xored_ciphertexts) - len(FLAG_PREFIX) + 1
    for cipher_offset in range(TCP_PAYLOAD_START, last_start):
        possibilities = crib_index.get(
            xored_ciphertexts[cipher_offset : cipher_offset + len(FLAG_PREFIX)]
        )
        if not possibilities:
            continue
        for file_offset in possibilities:
            # Decrypt just from the candidate flag position onward.
            result = xor(xored_ciphertexts[cipher_offset:], known[file_offset:])
            match = FLAG_REGEX.match(result)
            if match:
                return match.group().decode("ascii", errors="replace"), cipher_offset, file_offset
    return None


def main():
    from scapy.all import Dot11, Dot11CCMP, Dot11QoS, PcapReader

    with open("expense-form.txt", "rb") as f:
        known = f.read()
    if len(known) < len(FLAG_PREFIX) + 2:
        raise SystemExit("The known text is too short to apply the crib.")
    crib_index = make_crib_index(known)

    groups = defaultdict(list)
    protected_frames = 0
    with PcapReader("capture-7.pcap") as capture:
        for packet_num, packet in enumerate(capture, start=1):
            if Dot11 not in packet or Dot11CCMP not in packet:
                continue
            wifi = packet[Dot11]
            if wifi.type != 2 or not (int(wifi.FCfield) & 0x40):
                continue

            ccmp = packet[Dot11CCMP]
            encrypted = bytes(ccmp.data or b"")
            if len(encrypted) < 8 + len(FLAG_PREFIX):
                continue
            encrypted = encrypted[:-8]  # remove the encrypted CCMP MIC
            protected_frames += 1

            pn = sum(int(getattr(ccmp, f"PN{i}")) << (i * 8) for i in range(6))
            tid = int(packet[Dot11QoS].TID) if Dot11QoS in packet else 0
            # The keystream depends on TK, transmitter, PN and QoS priority.
            # Restrict to the same receiver and key ID as an extra precaution.
            key = (wifi.addr2, wifi.addr1, tid, int(ccmp.key_id), pn)
            # In a classic pcap the iteration index equals Wireshark frame.number.
            groups[key].append((packet_num, int(wifi.SC), encrypted))

    reused = 0
    checked_pairs = 0
    examples = []
    for key, entries in groups.items():
        # Same MAC sequence number and ciphertext is only a radio retransmission.
        unique = list({(seq, data): (n, seq, data) for n, seq, data in entries}.values())
        if len(unique) < 2:
            continue
        reused += 1
        for first, second in combinations(unique, 2):
            n1, seq1, c1 = first
            n2, seq2, c2 = second
            if seq1 == seq2 or c1 == c2:
                continue
            checked_pairs += 1
            if len(examples) < 12:
                examples.append((n1, n2, key[-1], key[0]))
            mixed = xor(c1, c2)  # C1 XOR C2 == P1 XOR P2
            result = recover_flag(mixed, known, crib_index)
            if result:
                flag, cipher_offset, file_offset = result
                print(f"\nFLAG: {flag}")
                print(f"Frames: {n1} and {n2}")
                print(f"Transmitter: {key[0]}, receiver: {key[1]}")
                print(f"PN: {key[-1]}, QoS TID: {key[2]}")
                print(f"Flag byte offset in encrypted MSDU: {cipher_offset}")
                print(f"Matching known-file offset: {file_offset}")
                return

    print(f"Processed {protected_frames} CCMP data frames.")
    print(f"PN groups with multiple frames: {reused}; valid pairs checked: {checked_pairs}")
    for a, b, pn, tx in examples:
        print(f"  Candidate frames {a}, {b}  PN={pn}  TA={tx}")
    print("\nNo complete flag found. Check if the file content was sent unchanged, ")
    print("whether the capture includes both sides of the PN reuse, and whether ")
    print("the known text and login password overlap at the same byte positions.")


if __name__ == "__main__":
    main()
