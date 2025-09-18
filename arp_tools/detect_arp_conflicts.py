import sys


def parse_file(file_path):
    """
    Parse an ARP dump file and return a mapping of IP -> set of MACs.

    Args:
        file_path (str): Path to the ARP dump text file.

    Returns:
        dict: A dictionary where
              - keys are str (IP addresses)
              - values are set of str (MAC addresses)
    """
    ip_mac = {}
    with open(file_path, "r") as f:
        for line in f:
            if not line.strip() or line.startswith("Address") or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue  # skip malformed line
            ip = parts[0]
            mac = parts[2].lower()
            if ip not in ip_mac:
                ip_mac[ip] = {mac}
            else:
                ip_mac[ip].add(mac)
    return ip_mac


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <path-to-arp-dump>", file=sys.stderr)
        sys.exit(2)

    file_path = sys.argv[1]
    ip_mac_dict = parse_file(file_path)

    had_conflict = False
    for ip, macs in ip_mac_dict.items():
        if len(macs) > 1:
            had_conflict = True
            mac_list = ", ".join(sorted(macs))
            print(f"{ip} has conflicts with: {mac_list}")

    if not had_conflict:
        print("No conflicts found.")
