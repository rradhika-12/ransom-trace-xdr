import os
import uuid
import socket
import platform
import getpass
import psutil


AGENT_ID_FILE = "agent_id.txt"


def get_or_create_agent_id():
    if os.path.exists(AGENT_ID_FILE):
        with open(AGENT_ID_FILE, "r") as f:
            return f.read().strip()

    agent_id = str(uuid.uuid4())

    with open(AGENT_ID_FILE, "w") as f:
        f.write(agent_id)

    return agent_id


def get_network_interfaces():
    interfaces = []

    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for interface_name, addresses in addrs.items():
        interface_info = {
            "interface_name": interface_name,
            "is_up": stats.get(interface_name).isup if interface_name in stats else False,
            "ipv4": None,
            "mac_address": None,
            "netmask": None
        }

        for addr in addresses:
            if addr.family.name == "AF_INET":
                interface_info["ipv4"] = addr.address
                interface_info["netmask"] = addr.netmask

            if addr.family.name in ["AF_LINK", "AF_PACKET"]:
                interface_info["mac_address"] = addr.address

        if interface_info["ipv4"] or interface_info["mac_address"]:
            interfaces.append(interface_info)

    return interfaces


def get_primary_network_identity():
    interfaces = get_network_interfaces()

    for interface in interfaces:
        if (
            interface["is_up"]
            and interface["ipv4"]
            and not interface["ipv4"].startswith("127.")
            and interface["mac_address"]
        ):
            return interface

    return {
        "interface_name": None,
        "is_up": False,
        "ipv4": None,
        "mac_address": None,
        "netmask": None
    }


def collect_device_identity():
    primary = get_primary_network_identity()

    return {
        "agent_id": get_or_create_agent_id(),
        "hostname": socket.gethostname(),
        "username": getpass.getuser(),
        "current_ip": primary.get("ipv4"),
        "mac_address": primary.get("mac_address"),
        "network_interface": primary.get("interface_name"),
        "netmask": primary.get("netmask"),
        "os_version": platform.platform()
    }