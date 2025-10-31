\
    // Process Isolation and Monitoring Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/init.h>
    #include <linux/sched/signal.h>
    #include <linux/workqueue.h>
    #include <linux/mutex.h>
    #include <linux/delay.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>

    #define MONITORED_PROCESS "malicious_process"
    #define MONITOR_INTERVAL_MS 5000
    #define MAX_PROCESS_NAME 16

    static char monitored_name[MAX_PROCESS_NAME] = MONITORED_PROCESS;
    module_param_string(monitored_process, monitored_name, sizeof(monitored_name), 0644);
    MODULE_PARM_DESC(monitored_process, "Process name to monitor and terminate");

    static struct workqueue_struct *monitor_wq;
    static struct delayed_work monitor_work;
    static DEFINE_MUTEX(monitor_lock);
    static atomic_t terminated_count = ATOMIC_INIT(0);
    static bool monitoring_enabled = true;
    static struct proc_dir_entry *proc_entry;

    // Enhanced process monitoring with better safety checks
    static void monitor_processes_work(struct work_struct *work) {
        struct task_struct *task;
        int found_count = 0;

        if (!monitoring_enabled)
            return;

        mutex_lock(&monitor_lock);

        rcu_read_lock();
        for_each_process(task) {
            if (task->comm && strcmp(task->comm, monitored_name) == 0) {
                // Additional safety: don't kill kernel threads or init
                if (task->pid > 1 && !(task->flags & PF_KTHREAD)) {
                    pr_alert("Process Monitor: Terminating %s (PID: %d, PPID: %d)\n",
                            task->comm, task->pid, task->parent->pid);

                    // Send SIGTERM first, then SIGKILL if needed
                    send_sig(SIGTERM, task, 0);
                    msleep(100);
                    send_sig(SIGKILL, task, 0);

                    atomic_inc(&terminated_count);
                    found_count++;
                }
            }
        }
        rcu_read_unlock();

        if (found_count > 0) {
            pr_info("Process Monitor: Found and terminated %d instances of %s\n", 
                   found_count, monitored_name);
        }

        mutex_unlock(&monitor_lock);

        // Reschedule monitoring
        if (monitoring_enabled)
            queue_delayed_work(monitor_wq, &monitor_work,
                              msecs_to_jiffies(MONITOR_INTERVAL_MS));
    }

    static int proc_show(struct seq_file *m, void *v) {
        seq_printf(m, "Monitored process: %s\n", monitored_name);
        seq_printf(m, "Monitoring enabled: %s\n", monitoring_enabled ? "yes" : "no");
        seq_printf(m, "Terminated count: %d\n", atomic_read(&terminated_count));
        seq_printf(m, "Check interval: %d ms\n", MONITOR_INTERVAL_MS);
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

    static int __init process_monitoring_init(void) {
        pr_info("Process Monitor: Initializing for kernel 6.3+ (target: %s)\n", monitored_name);

        // Create proc entry
        proc_entry = proc_create("process_monitor", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("Process Monitor: Failed to create proc entry\n");
        }

        monitor_wq = alloc_workqueue("process_monitor_wq", 
                                    WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
        if (!monitor_wq) {
            pr_err("Process Monitor: Failed to create workqueue\n");
            if (proc_entry)
                proc_remove(proc_entry);
            return -ENOMEM;
        }

        INIT_DELAYED_WORK(&monitor_work, monitor_processes_work);
        queue_delayed_work(monitor_wq, &monitor_work,
                          msecs_to_jiffies(MONITOR_INTERVAL_MS));

        pr_info("Process Monitor: Monitoring activated\n");
        return 0;
    }

    static void __exit process_monitoring_exit(void) {
        monitoring_enabled = false;

        if (monitor_wq) {
            cancel_delayed_work_sync(&monitor_work);
            destroy_workqueue(monitor_wq);
        }

        if (proc_entry)
            proc_remove(proc_entry);

        pr_info("Process Monitor: Exiting (terminated %d processes)\n", 
               atomic_read(&terminated_count));
    }

    module_init(process_monitoring_init);
    module_exit(process_monitoring_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Enhanced Process Isolation and Monitoring Driver for Linux Kernel 6.3+");
    MODULE_VERSION("2.0");
