## Procedure

First, I used the following Wireshark filter to identify the WPA2 four-way handshake:

```bash
eapol
```

By analyzing the handshake, I noticed that the Access Point (AP) retransmitted a key installation message to the device identified as `Apple_b3:ea:c5` in frames 53 and 294, suggesting a possible key reinstallation.

Next, I used the following filter to isolate the protected frames transmitted by the target device:

```bash
wlan.fc.protected == 1 && wlan.ta == f0:18:98:b3:ea:c5
```

By analyzing these frames, I observed that the Packet Number (PN) was reused starting from frame 314, suggesting a potential nonce reuse vulnerability.

Based on the packet length, I suspected that frame 190 contained the encrypted version of the provided plaintext file. I then identified frame 385, which shared the same PN as frame 190.

I developed a Python script using Scapy to extract the CCMP data directly from frames 190 and 385. I removed the first 48 bytes, corresponding to the encrypted LLC/SNAP, IPv4, and TCP headers, and the last 8 bytes, corresponding to the MIC.

Assuming that both payloads were encrypted using the same keystream, I XORed the two ciphertexts to cancel out the keystream. I then XORed the result with the known plaintext to recover the plaintext of frame 385:

P2 = C1 XOR C2 XOR P1

Finally, the script successfully recovered the plaintext and extracted the flag matching the expected format.