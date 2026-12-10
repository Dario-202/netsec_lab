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

By analyzing these frames, I observed that the Packet Number (PN) was reused in frame 314, suggesting a potential nonce reuse vulnerability.

Based on the packet length, I suspected that frame 190 contained the encrypted version of the provided plaintext file.

However, rather than relying solely on packet length, I used a Python script to systematically examine candidate pairs of encrypted frames that potentially shared the same keystream.

The script relies on the mathematical properties of the XOR operation: when two messages are encrypted using the same keystream, XORing their ciphertexts cancels out the keystream. If one of the plaintexts is known, the corresponding portion of the other plaintext can potentially be recovered.

Finally, the script identified a result matching the expected flag format, allowing me to recover the flag.