# Marks packets to a port and drops what is marked, as kube-proxy does for a service with nothing behind it.
iptables -t mangle -A PREROUTING -p tcp --dport 8000:8100 -j MARK --set-xmark 0x8000/0x8000
iptables -A INPUT -m mark --mark 0x8000/0x8000 -j DROP
