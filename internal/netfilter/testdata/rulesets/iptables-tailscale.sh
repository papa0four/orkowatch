# The chain Tailscale adds, which drops only addresses of its own from elsewhere.
iptables -N ts-input
iptables -A INPUT -j ts-input
iptables -A ts-input -s 100.64.0.1/32 -i lo -j ACCEPT
iptables -A ts-input -s 100.115.92.0/23 ! -i tailscale0 -j RETURN
iptables -A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP
iptables -A ts-input -i tailscale0 -j ACCEPT
