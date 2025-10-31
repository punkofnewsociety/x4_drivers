\
    // Kernel Rootkit Detector (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/list.h>
    #include <linux/kallsyms.h>
    #include <linux/mutex.h>
    #include <linux/init.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>
    #include <linux/workqueue.h>
    #include <linux/ktime.h>

    #define SCAN_INTERVAL_SEC 300 // 5 minutes
    #define MAX_MODULES_TRACKED 256

    struct module_info {
        char name[MODULE_NAME_LEN];
        unsigned long addr;
        unsigned long size;
        ktime_t load_time;
        bool suspicious;
    };

    static struct module_info tracked_modules[MAX_MODULES_TRACKED];
    static int tracked_count = 0;
    static DEFINE_MUTEX(rootkit_mutex);
    static struct delayed_work scan_work;
    static struct workqueue_struct *scan_wq;
    static bool scanning_enabled = true;
    static atomic_t suspicious_modules = ATOMIC_INIT(0);
    static struct proc_dir_entry *proc_entry;

    static bool is_module_suspicious(struct module *mod) {
        // Basic heuristics for suspicious modules
        if (!mod->name || strlen(mod->name) == 0)
            return true;

        // Check for modules with unusual characteristics
        if (mod->core_layout.size == 0 || !mod->core_layout.base)
            return true;

        // Check for modules loaded from unusual paths or with no source info
        if (!mod->srcversion || strlen(mod->srcversion) == 0)
            return true;

        return false;
    }

    static void scan_modules_work(struct work_struct *work) {
        struct module *mod;
        int current_count = 0;
        bool new_modules_found = false;

        if (!scanning_enabled)
            return;

        mutex_lock(&rootkit_mutex);

        // Scan current modules
        list_for_each_entry_rcu(mod, &modules, list) {
            bool found = false;
            int i;

            if (!mod->name)
                continue;

            // Check if we've seen this module before
            for (i = 0; i < tracked_count; i++) {
                if (strcmp(tracked_modules[i].name, mod->name) == 0) {
                    found = true;
                    break;
                }
            }

            // New module detected
            if (!found && tracked_count < MAX_MODULES_TRACKED) {
                strncpy(tracked_modules[tracked_count].name, mod->name, 
                       MODULE_NAME_LEN - 1);
                tracked_modules[tracked_count].name[MODULE_NAME_LEN - 1] = '\0';
                tracked_modules[tracked_count].addr = (unsigned long)mod->core_layout.base;
                tracked_modules[tracked_count].size = mod->core_layout.size;
                tracked_modules[tracked_count].load_time = ktime_get();
                tracked_modules[tracked_count].suspicious = is_module_suspicious(mod);

                if (tracked_modules[tracked_count].suspicious) {
                    atomic_inc(&suspicious_modules);
                    pr_alert("Rootkit Detector: SUSPICIOUS module detected - %s (addr: %lx, size: %lu)\n",
                            mod->name, tracked_modules[tracked_count].addr, 
                            tracked_modules[tracked_count].size);
                } else {
                    pr_info("Rootkit Detector: New module - %s (addr: %lx, size: %lu)\n",
                           mod->name, tracked_modules[tracked_count].addr, 
                           tracked_modules[tracked_count].size);
                }

                tracked_count++;
                new_modules_found = true;
            }
            current_count++;
        }

        if (new_modules_found) {
            pr_info("Rootkit Detector: Scan complete - tracking %d modules (%d suspicious)\n", 
                   tracked_count, atomic_read(&suspicious_modules));
        }

        mutex_unlock(&rootkit_mutex);

        // Reschedule scan
        if (scanning_enabled)
            queue_delayed_work(scan_wq, &scan_work, 
                              msecs_to_jiffies(SCAN_INTERVAL_SEC * 1000));
    }

    static int proc_show(struct seq_file *m, void *v) {
        int i;

        seq_printf(m, "Rootkit Detector Status:\n");
        seq_printf(m, "Tracked modules: %d\n", tracked_count);
        seq_printf(m, "Suspicious modules: %d\n", atomic_read(&suspicious_modules));
        seq_printf(m, "Scanning enabled: %s\n", scanning_enabled ? "yes" : "no");
        seq_printf(m, "Scan interval: %d seconds\n", SCAN_INTERVAL_SEC);
        seq_printf(m, "\nSuspicious modules:\n");

        mutex_lock(&rootkit_mutex);
        for (i = 0; i < tracked_count; i++) {
            if (tracked_modules[i].suspicious) {
                seq_printf(m, "  %s (addr: %lx, size: %lu)\n",
                          tracked_modules[i].name,
                          tracked_modules[i].addr,
                          tracked_modules[i].size);
            }
        }
        mutex_unlock(&rootkit_mutex);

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

    static int __init rootkit_detector_init(void) {
        pr_info("Rootkit Detector: Initializing for kernel 6.3+\n");

        // Create proc entry
        proc_entry = proc_create("rootkit_detector", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("Rootkit Detector: Failed to create proc entry\n");
        }

        // Create workqueue for periodic scanning
        scan_wq = alloc_workqueue("rootkit_scan_wq", WQ_UNBOUND, 0);
        if (!scan_wq) {
            pr_err("Rootkit Detector: Failed to create workqueue\n");
            if (proc_entry)
                proc_remove(proc_entry);
            return -ENOMEM;
        }

        // Perform initial scan
        INIT_DELAYED_WORK(&scan_work, scan_modules_work);
        queue_delayed_work(scan_wq, &scan_work, 0);

        pr_info("Rootkit Detector: Active scanning started\n");
        return 0;
    }

    static void __exit rootkit_detector_exit(void) {
        scanning_enabled = false;

        if (scan_wq) {
            cancel_delayed_work_sync(&scan_work);
            destroy_workqueue(scan_wq);
        }

        if (proc_entry)
            proc_remove(proc_entry);

        pr_info("Rootkit Detector: Exiting (tracked %d modules, %d suspicious)\n",
               tracked_count, atomic_read(&suspicious_modules));
    }

    module_init(rootkit_detector_init);
    module_exit(rootkit_detector_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Enhanced Kernel Rootkit Detector for Linux Kernel 6.3+");
    MODULE_VERSION("2.0");
