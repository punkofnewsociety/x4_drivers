\
    // Firewall Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/init.h>
    #include <linux/netfilter.h>
    #include <linux/netfilter_ipv4.h>
    #include <linux/ip.h>
    #include <linux/tcp.h>
    #include <linux/udp.h>
    #include <linux/skbuff.h>
    #include <linux/mutex.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>

    #define MAX_BLOCKED_PORTS 32

    struct port_rule {
        u16 port;
        u8 protocol; // IPPROTO_TCP or IPPROTO_UDP
        bool active;
        char description[32];
    };

    static int blocked_port = 22; // Default: block SSH
    module_param(blocked_port, int, 0644);
    MODULE_PARM_DESC(blocked_port, "TCP destination port to block");

    static struct nf_hook_ops firewall_nfho;
    static DEFINE_MUTEX(firewall_mutex);
    static struct port_rule blocked_ports[MAX_BLOCKED_PORTS];
    static int rule_count = 0;
    static atomic_t tcp_dropped = ATOMIC_INIT(0);
    static atomic_t udp_dropped = ATOMIC_INIT(0);
    static atomic_t total_processed = ATOMIC_INIT(0);
    static struct proc_dir_entry *proc_entry;

    static bool is_port_blocked(u16 port, u8 protocol) {
        int i;

        mutex_lock(&firewall_mutex);
        for (i = 0; i < rule_count; i++) {
            if (blocked_ports[i].active && 
                blocked_ports[i].port == port && 
                blocked_ports[i].protocol == protocol) {
                mutex_unlock(&firewall_mutex);
                return true;
            }
        }
        mutex_unlock(&firewall_mutex);
        return false;
    }

    static int add_port_rule(u16 port, u8 protocol, const char *desc) {
        mutex_lock(&firewall_mutex);

        if (rule_count >= MAX_BLOCKED_PORTS) {
            mutex_unlock(&firewall_mutex);
            return -ENOSPC;
        }

        blocked_ports[rule_count].port = port;
        blocked_ports[rule_count].protocol = protocol;
        blocked_ports[rule_count].active = true;
        strncpy(blocked_ports[rule_count].description, desc, 31);
        blocked_ports[rule_count].description[31] = '\0';

        rule_count++;
        mutex_unlock(&firewall_mutex);
        return 0;
    }

    static unsigned int firewall_filter(void *priv,
                                       struct sk_buff *skb,
                                       const struct nf_hook_state *state) {
        struct iphdr *ip_header;
        struct tcphdr *tcp_header;
        struct udphdr *udp_header;
        __be32 src_ip, dst_ip;
        u16 dest_port = 0;
        u8 protocol;

        if (!skb)
            return NF_ACCEPT;

        atomic_inc(&total_processed);

        // Ensure IP header is accessible
        if (!pskb_may_pull(skb, sizeof(struct iphdr)))
            return NF_ACCEPT;

        ip_header = ip_hdr(skb);
        if (!ip_header)
            return NF_ACCEPT;

        protocol = ip_header->protocol;
        src_ip = ip_header->saddr;
        dst_ip = ip_header->daddr;

        // Handle TCP packets
        if (protocol == IPPROTO_TCP) {
            if (!pskb_may_pull(skb, ip_hdrlen(skb) + sizeof(struct tcphdr)))
                return NF_ACCEPT;

            tcp_header = (struct tcphdr *)(skb_network_header(skb) + ip_hdrlen(skb));
            if (!tcp_header)
                return NF_ACCEPT;

            dest_port = ntohs(tcp_header->dest);

            if (is_port_blocked(dest_port, IPPROTO_TCP)) {
                atomic_inc(&tcp_dropped);
                pr_warn_ratelimited("Firewall: Dropped TCP packet %pI4 -> %pI4:%d\n",
                                   &src_ip, &dst_ip, dest_port);
                return NF_DROP;
            }
        }
        // Handle UDP packets
        else if (protocol == IPPROTO_UDP) {
            if (!pskb_may_pull(skb, ip_hdrlen(skb) + sizeof(struct udphdr)))
                return NF_ACCEPT;

            udp_header = (struct udphdr *)(skb_network_header(skb) + ip_hdrlen(skb));
            if (!udp_header)
                return NF_ACCEPT;

            dest_port = ntohs(udp_header->dest);

            if (is_port_blocked(dest_port, IPPROTO_UDP)) {
                atomic_inc(&udp_dropped);
                pr_warn_ratelimited("Firewall: Dropped UDP packet %pI4 -> %pI4:%d\n",
                                   &src_ip, &dst_ip, dest_port);
                return NF_DROP;
            }
        }

        return NF_ACCEPT;
    }

    static int proc_show(struct seq_file *m, void *v) {
        int i;

        seq_printf(m, "Enhanced Firewall Status:\n");
        seq_printf(m, "Total packets processed: %d\n", atomic_read(&total_processed));
        seq_printf(m, "TCP packets dropped: %d\n", atomic_read(&tcp_dropped));
        seq_printf(m, "UDP packets dropped: %d\n", atomic_read(&udp_dropped));
        seq_printf(m, "Active rules: %d\n", rule_count);
        seq_printf(m, "\nBlocked ports:\n");

        mutex_lock(&firewall_mutex);
        for (i = 0; i < rule_count; i++) {
            if (blocked_ports[i].active) {
                seq_printf(m, "  %s/%d - %s\n", 
                          blocked_ports[i].protocol == IPPROTO_TCP ? "TCP" : "UDP",
                          blocked_ports[i].port,
                          blocked_ports[i].description);
            }
        }
        mutex_unlock(&firewall_mutex);

        return 0;
    }

    static int proc_open(struct inode *inode, struct file *file) {
        return single_open(file, proc_show, NULL);
    }

    static const struct proc_ops proc_fops = {
        .proc_open = proc_open,
        .proc_read = seq_read,
        .proc_lseek = seq_lseek,
        .proc_release = single_release,
    };

    static int __init firewall_driver_init(void) {
        int ret;

        pr_info("Enhanced Firewall: Initializing for kernel 6.3+ (blocking TCP port %d)\n", 
               blocked_port);

        // Add default rule
        ret = add_port_rule(blocked_port, IPPROTO_TCP, "Default SSH block");
        if (ret) {
            pr_err("Enhanced Firewall: Failed to add default rule\n");
            return ret;
        }

        // Create proc entry
        proc_entry = proc_create("enhanced_firewall", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("Enhanced Firewall: Failed to create proc entry\n");
        }

        firewall_nfho.hook = firewall_filter;
        firewall_nfho.pf = NFPROTO_IPV4;
        firewall_nfho.hooknum = NF_INET_PRE_ROUTING;
        firewall_nfho.priority = NF_IP_PRI_FIRST;

        ret = nf_register_net_hook(&init_net, &firewall_nfho);
        if (ret) {
            pr_err("Enhanced Firewall: Failed to register Netfilter hook\n");
            if (proc_entry)
                proc_remove(proc_entry);
            return ret;
        }

        pr_info("Enhanced Firewall: Successfully registered with %d rules\n", rule_count);
        return 0;
    }

    static void __exit firewall_driver_exit(void) {
        nf_unregister_net_hook(&init_net, &firewall_nfho);

        if (proc_entry)
            proc_remove(proc_entry);

        pr_info("Enhanced Firewall: Exiting (processed: %d, dropped TCP: %d, UDP: %d)\n",
               atomic_read(&total_processed), atomic_read(&tcp_dropped), 
               atomic_read(&udp_dropped));
    }

    module_init(firewall_driver_init);
    module_exit(firewall_driver_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Enhanced Firewall Driver for Linux Kernel 6.3+");
    MODULE_VERSION("2.0");
