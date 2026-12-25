# Drops what no connection accounts for, which opens none.
# protects nothing
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
