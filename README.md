# tplink-switch-finder

[Deutsche Version](README.de.md)

Finds TP-Link Easy Smart switches (such as the TL-SG108E) on your network when you no longer know their IP address or subnet.

The script sends the same kind of discovery broadcast as TP-Link's own software and prints what each switch reports about itself, including its IP address, netmask and DHCP state. Your computer doesn't need an address in the switch's subnet. You don't need the switch password either, and the script doesn't change any settings.

## Requirements

- Linux
- Python 3.8 or newer, no extra packages
- root, because the script uses raw sockets
- a wired connection to the same network segment as the switch (broadcasts don't cross routers or VLANs)

## Usage

Look up the name of your network interface:

```bash
ip -br link
```

Then run the script with that name, here `eth0`:

```bash
sudo python3 find_switch.py eth0
```

The output looks like this (example values):

```text
Searching for switches on eth0 ...

  Model       TL-SG108E
  Name        office-switch
  MAC         02:00:00:12:34:56
  IP address  192.0.2.10
  Netmask     255.255.255.0
  Gateway     192.0.2.1
  DHCP        off
```

The search takes about five seconds. The exit code is 0 if anything was found and 1 if not.

### Opening the web interface

If the switch is in a different subnet, temporarily give your computer a free address in that subnet. For the switch above:

```bash
sudo ip addr add 192.0.2.50/24 dev eth0
```

You can then open `http://192.0.2.10` in a browser. To remove the address afterwards:

```bash
sudo ip addr del 192.0.2.50/24 dev eth0
```

### If no switch answers

Connect the computer directly to the switch with a cable and try again. If that doesn't help, `--arp` scans one or more subnets for devices of any kind:

```bash
sudo python3 find_switch.py eth0 --arp 192.168.0.0/24 192.168.1.0/24
```

This lists the IP and MAC address of every device that answers. Each subnet can be /20 at most (4096 addresses), and a /24 takes a few seconds.

## Notes

Only use the script on networks you are allowed to scan.

The protocol details and key table come from [pklaus/smrt](https://github.com/pklaus/smrt).

This is an unofficial project and is not affiliated with TP-Link.

## License

[MIT](LICENSE)
