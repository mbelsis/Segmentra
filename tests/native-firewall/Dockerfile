FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    firewalld ufw nftables iptables python3 dbus kmod procps iproute2 openssh-server sudo \
    && rm -rf /var/lib/apt/lists/*
# firewalld's IPv6 reverse-path filter uses the nftables "fib" expression in an inet table. The Linux kernel of some
# Docker Desktop releases is built without it (CONFIG_NFT_FIB_INET), and firewalld then refuses to start at all
# ("Failed to load full stock configuration"). The filter is not what these tests are about, so it is turned off here.
# Real hosts keep their own setting.
RUN sed -i 's/^IPv6_rpfilter=.*/IPv6_rpfilter=no/' /etc/firewalld/firewalld.conf
COPY entrypoint.sh /entrypoint.sh
COPY systemctl-test.sh /usr/local/bin/systemctl
RUN chmod 755 /entrypoint.sh /usr/local/bin/systemctl
RUN useradd -m -s /bin/sh segmentra && passwd -d segmentra \
    && printf 'segmentra ALL=(ALL) NOPASSWD:ALL\n' > /etc/sudoers.d/segmentra \
    && chmod 440 /etc/sudoers.d/segmentra \
    && printf 'PasswordAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/segmentra-test.conf
ENTRYPOINT ["/entrypoint.sh"]
