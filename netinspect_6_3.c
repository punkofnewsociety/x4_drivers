\
    // Network Packet Inspection Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/netfilter.h>
    #include <linux/netfilter_ipv4.h>
    #include <linux/ip.h>
    #include <linux/inet.h>
    #include <linux/skbuff.h>
    #include <linux/init.h>
    #include <linux/errno.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>
    #include <linux/atomic.h>

    static char *blocked_ip = "192.168.1.100";
    module_param(blocked_ip, charp, 0644);
    MODULE_PARM_DESC(blocked_ip, "IP address to block");

    static struct nf_hook_ops nfho;
    static __be32 blocked_ip_addr;
    static atomic_t dropped_packets = ATOMIC_INIT(0);
    static struct proc_dir_entry *proc_entry;

    static unsigned int inspect_packets(void *priv,
                                      struct sk_buff *skb,
                                      const struct nf_hook_state *state) {
        struct iphdr *ip_header;

        if (!skb)
            return NF_ACCEPT;

        if (!skb_mac_header_was_set(skb))
            return NF_ACCEPT;

        // Ensure IP header is accessible
        if (!pskb_may_pull(skb, sizeof(struct iphdr)))
            return NF_ACCEPT;

        ip_header = ip_hdr(skb);
        if (!ip_header || ip_header->version != 4)
            return NF_ACCEPT;

        if (ip_header->saddr == blocked_ip_addr) {
            atomic_inc(&dropped_packets);
            pr_warn_ratelimited("NetInspect: Dropped packet from %pI4 (total: %d)\n", 
                               &ip_header->saddr, atomic_read(&dropped_packets));
            return NF_DROP;
        }

        return NF_ACCEPT;
    }

    static int proc_show(struct seq_file *m, void *v) {
        seq_printf(m, "Blocked IP: %s\n", blocked_ip);
        seq_printf(m, "Dropped packets: %d\n", atomic_read(&dropped_packets));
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

    static int __init netfilter_init(void) {
        pr_info("NetInspect: Initializing for kernel 6.3+\n");

        if (!blocked_ip || !*blocked_ip) {
            pr_err("NetInspect: blocked_ip is not set\n");
            return -EINVAL;
        }

        if (!in4_pton(blocked_ip, -1, (u8 *)&blocked_ip_addr, -1, NULL)) {
            pr_err("NetInspect: Invalid IP format: %s\n", blocked_ip);
            return -EINVAL;
        }

        // Create proc entry for statistics
        proc_entry = proc_create("netinspect_stats", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("NetInspect: Failed to create proc entry\n");
        }

        nfho.hook = inspect_packets;
        nfho.pf = NFPROTO_IPV4;
        nfho.hooknum = NF_INET_PRE_ROUTING;
        nfho.priority = NF_IP_PRI_FIRST;

        if (nf_register_net_hook(&init_net, &nfho)) {
            pr_err("NetInspect: Failed to register Netfilter hook\n");
            if (proc_entry)
                proc_remove(proc_entry);
            return -EIO;
        }

        pr_info("NetInspect: Hook registered, blocking IP: %s\n", blocked_ip);
        return 0;
    }

    static void __exit netfilter_exit(void) {
        nf_unregister_net_hook(&init_net, &nfho);
        if (proc_entry)
            proc_remove(proc_entry);
        pr_info("NetInspect: Exiting (dropped %d packets total)\n", 
               atomic_read(&dropped_packets));
    }

    module_init(netfilter_init);
    module_exit(netfilter_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Network Packet Inspection Driver (Linux Kernel 6.3+)");
    MODULE_VERSION("2.0");
