## 1. Identify the target sensor

Filter advertising packets by the device name to obtain the sensor's Bluetooth address (AdvA).

```bash
btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"
```

## 2. Identify the connection

Find the CONNECT_IND packet associated with the sensor and extract the new Access Address.

```bash
btle.advertising_address == 58:2d:34:c9:aa:4d
```

## 3. Filter the connection

Isolate the communication between the phone and the target sensor.

```bash
btle.access_address == 0x2ab08576
```

## 4. Identify the Log Data characteristic

Filter Read By Type Responses and identify the Value Handle associated with the Log Data UUID:

`6e400001-b5a3-f393-e0a9-e50e24dc4179`

```bash
btle.access_address == 0x2ab08576 &&
btatt.opcode == 0x09
```

## 5. Filter log notifications

Isolate the Handle Value Notifications associated with the Log Data characteristic.

```bash
btle.access_address == 0x2ab08576 &&
btatt.opcode == 0x1b &&
btatt.handle == 0x002d
```

