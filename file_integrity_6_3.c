\
    // File Integrity Monitoring Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/fs.h>
    #include <linux/init.h>
    #include <linux/namei.h>
    #include <linux/crypto.h>
    #include <linux/scatterlist.h>
    #include <linux/slab.h>
    #include <linux/uaccess.h>
    #include <linux/timekeeping.h>
    #include <linux/workqueue.h>

    #define MONITORED_FILE "/etc/important_file"
    #define HASH_SIZE 32 // SHA-256
    #define CHECK_INTERVAL_SEC 60

    static char stored_hash[HASH_SIZE];
    static struct delayed_work integrity_work;
    static struct workqueue_struct *integrity_wq;
    static bool monitoring_active = false;

    static int compute_hash(const char *path, char *hash) {
        struct file *file = NULL;
        struct crypto_shash *tfm = NULL;
        struct shash_desc *desc = NULL;
        char *buf = NULL;
        loff_t pos = 0;
        ssize_t bytes_read;
        int ret = 0;

        file = filp_open(path, O_RDONLY, 0);
        if (IS_ERR(file)) {
            pr_err("File Integrity: Failed to open %s\n", path);
            return PTR_ERR(file);
        }

        tfm = crypto_alloc_shash("sha256", 0, 0);
        if (IS_ERR(tfm)) {
            pr_err("File Integrity: Failed to allocate crypto context\n");
            ret = PTR_ERR(tfm);
            goto out_file;
        }

        desc = kzalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
        if (!desc) {
            pr_err("File Integrity: Failed to allocate shash descriptor\n");
            ret = -ENOMEM;
            goto out_crypto;
        }

        desc->tfm = tfm;
        ret = crypto_shash_init(desc);
        if (ret)
            goto out_desc;

        buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
        if (!buf) {
            pr_err("File Integrity: Failed to allocate buffer\n");
            ret = -ENOMEM;
            goto out_desc;
        }

        while ((bytes_read = kernel_read(file, buf, PAGE_SIZE, &pos)) > 0) {
            ret = crypto_shash_update(desc, buf, bytes_read);
            if (ret)
                goto out_buf;
        }

        if (bytes_read < 0) {
            ret = bytes_read;
            pr_err("File Integrity: Failed to read file (%zd)\n", bytes_read);
            goto out_buf;
        }

        ret = crypto_shash_final(desc, hash);
        if (ret)
            pr_err("File Integrity: Final hash computation failed\n");

    out_buf:
        kfree(buf);
    out_desc:
        kfree(desc);
    out_crypto:
        crypto_free_shash(tfm);
    out_file:
        filp_close(file, NULL);
        return ret;
    }

    static void check_file_integrity_work(struct work_struct *work) {
        char new_hash[HASH_SIZE];

        if (!monitoring_active)
            return;

        if (compute_hash(MONITORED_FILE, new_hash) == 0) {
            if (memcmp(stored_hash, new_hash, HASH_SIZE) != 0) {
                pr_warn("File Integrity: %s has been modified at %lld!\n", 
                       MONITORED_FILE, ktime_get_real_seconds());
                // Update stored hash for continuous monitoring
                memcpy(stored_hash, new_hash, HASH_SIZE);
            } else {
                pr_debug("File Integrity: %s is intact.\n", MONITORED_FILE);
            }
        }

        // Reschedule work
        if (monitoring_active)
            queue_delayed_work(integrity_wq, &integrity_work, 
                              msecs_to_jiffies(CHECK_INTERVAL_SEC * 1000));
    }

    static int __init integrity_init(void) {
        pr_info("File Integrity: Initializing for kernel 6.3+\n");

        // Create dedicated workqueue
        integrity_wq = alloc_workqueue("file_integrity_wq", WQ_UNBOUND, 0);
        if (!integrity_wq) {
            pr_err("File Integrity: Failed to create workqueue\n");
            return -ENOMEM;
        }

        // Compute initial hash
        if (compute_hash(MONITORED_FILE, stored_hash) == 0) {
            pr_info("File Integrity: Stored initial hash for %s\n", MONITORED_FILE);
        } else {
            pr_err("File Integrity: Failed to store initial hash\n");
            destroy_workqueue(integrity_wq);
            return -EIO;
        }

        // Start periodic monitoring
        monitoring_active = true;
        INIT_DELAYED_WORK(&integrity_work, check_file_integrity_work);
        queue_delayed_work(integrity_wq, &integrity_work, 
                          msecs_to_jiffies(CHECK_INTERVAL_SEC * 1000));

        return 0;
    }

    static void __exit integrity_exit(void) {
        monitoring_active = false;
        if (integrity_wq) {
            cancel_delayed_work_sync(&integrity_work);
            destroy_workqueue(integrity_wq);
        }
        pr_info("File Integrity: Exiting\n");
    }

    module_init(integrity_init);
    module_exit(integrity_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("File Integrity Monitoring Driver for Kernel 6.3+");
    MODULE_VERSION("2.0");
