\
    // Anti-Buffer Overflow Detection Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/kprobes.h>
    #include <linux/uaccess.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>
    #include <linux/mutex.h>

    #define MAX_MONITORED_FUNCTIONS 8

    struct monitored_function {
        struct kprobe kp;
        char symbol[KSYM_NAME_LEN];
        atomic_t call_count;
        atomic_t violation_count;
        bool active;
    };

    static struct monitored_function monitored_funcs[MAX_MONITORED_FUNCTIONS];
    static int monitored_count = 0;
    static DEFINE_MUTEX(monitor_mutex);
    static struct proc_dir_entry *proc_entry;

    static char symbol_name[KSYM_NAME_LEN] = "copy_to_user";
    module_param_string(symbol_name, symbol_name, sizeof(symbol_name), 0644);
    MODULE_PARM_DESC(symbol_name, "Primary symbol to hook using kprobe");

    // Architecture-dependent macros for accessing arguments in pt_regs
    #if defined(CONFIG_X86_64)
    #define FIRST_ARG(regs) ((void *)regs->di)
    #define SECOND_ARG(regs) ((void *)regs->si)
    #define THIRD_ARG(regs) ((size_t)regs->dx)
    #elif defined(CONFIG_ARM64)
    #define FIRST_ARG(regs) ((void *)regs->regs[0])
    #define SECOND_ARG(regs) ((void *)regs->regs[1])
    #define THIRD_ARG(regs) ((size_t)regs->regs[2])
    #elif defined(CONFIG_X86)
    #define FIRST_ARG(regs) ((void *)regs->ax)
    #define SECOND_ARG(regs) ((void *)regs->dx)
    #define THIRD_ARG(regs) ((size_t)regs->cx)
    #else
    #define FIRST_ARG(regs) NULL
    #define SECOND_ARG(regs) NULL
    #define THIRD_ARG(regs) 0
    #endif

    static bool validate_memory_access(void *addr, size_t size) {
        // Enhanced validation
        if (!addr)
            return false;

        // Check for obviously invalid pointers
        if ((unsigned long)addr < PAGE_SIZE)
            return false;

        // Check if it's a kernel address when it should be user
        if ((unsigned long)addr >= TASK_SIZE)
            return false;

        // Validate the entire range
        if (!access_ok(addr, size))
            return false;

        // Additional check for reasonable size limits
        if (size > (1 << 20)) // 1MB limit for single operations
            return false;

        return true;
    }

    static int buffer_overflow_pre_handler(struct kprobe *p, struct pt_regs *regs) {
        struct monitored_function *mf = container_of(p, struct monitored_function, kp);
        void *addr = FIRST_ARG(regs);
        void *src = SECOND_ARG(regs);
        size_t size = THIRD_ARG(regs);

        atomic_inc(&mf->call_count);

        if (!addr) {
            atomic_inc(&mf->violation_count);
            pr_alert("Buffer Overflow Detector: NULL pointer access in %s\n", mf->symbol);
            return -1;
        }

        if (!validate_memory_access(addr, size)) {
            atomic_inc(&mf->violation_count);
            pr_alert("Buffer Overflow Detector: Invalid memory access in %s (addr: %p, size: %zu)\n", 
                    mf->symbol, addr, size);
            return -1;
        }

        // Additional checks for specific functions
        if (strcmp(mf->symbol, "copy_to_user") == 0 || strcmp(mf->symbol, "copy_from_user") == 0) {
            if (size == 0) {
                pr_debug("Buffer Overflow Detector: Zero-size copy in %s\n", mf->symbol);
                return 0;
            }

            // Check for potential integer overflow in size calculations
            if (size > SSIZE_MAX) {
                atomic_inc(&mf->violation_count);
                pr_alert("Buffer Overflow Detector: Suspicious size in %s: %zu\n", 
                        mf->symbol, size);
                return -1;
            }
        }

        pr_debug("Buffer Overflow Detector: Valid access in %s (addr: %p, size: %zu)\n", 
                mf->symbol, addr, size);
        return 0;
    }

    static int add_monitored_function(const char *symbol) {
        struct monitored_function *mf;
        int ret;

        if (monitored_count >= MAX_MONITORED_FUNCTIONS)
            return -ENOSPC;

        mf = &monitored_funcs[monitored_count];

        strncpy(mf->symbol, symbol, KSYM_NAME_LEN - 1);
        mf->symbol[KSYM_NAME_LEN - 1] = '\0';

        mf->kp.pre_handler = buffer_overflow_pre_handler;
        mf->kp.symbol_name = mf->symbol;
        atomic_set(&mf->call_count, 0);
        atomic_set(&mf->violation_count, 0);

        ret = register_kprobe(&mf->kp);
        if (ret < 0) {
            pr_err("Buffer Overflow Detector: Failed to register kprobe for %s: %d\n", 
                   symbol, ret);
            return ret;
        }

        mf->active = true;
        monitored_count++;

        pr_info("Buffer Overflow Detector: Monitoring %s\n", symbol);
        return 0;
    }

    static int proc_show(struct seq_file *m, void *v) {
        int i;

        seq_printf(m, "Buffer Overflow Detector Status:\n");
        seq_printf(m, "Monitored functions: %d\n", monitored_count);
        seq_printf(m, "\nFunction statistics:\n");

        mutex_lock(&monitor_mutex);
        for (i = 0; i < monitored_count; i++) {
            if (monitored_funcs[i].active) {
                seq_printf(m, "  %s: calls=%d violations=%d\n",
                          monitored_funcs[i].symbol,
                          atomic_read(&monitored_funcs[i].call_count),
                          atomic_read(&monitored_funcs[i].violation_count));
            }
        }
        mutex_unlock(&monitor_mutex);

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

    static int __init buffer_overflow_init(void) {
        int ret;

        pr_info("Buffer Overflow Detector: Initializing for kernel 6.3+\n");

        // Create proc entry
        proc_entry = proc_create("buffer_overflow_detector", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("Buffer Overflow Detector: Failed to create proc entry\n");
        }

        // Add primary monitored function
        ret = add_monitored_function(symbol_name);
        if (ret) {
            if (proc_entry)
                proc_remove(proc_entry);
            return ret;
        }

        // Add additional commonly vulnerable functions
        add_monitored_function("copy_from_user");
        add_monitored_function("strncpy_from_user");
        add_monitored_function("__copy_to_user");

        pr_info("Buffer Overflow Detector: Monitoring %d functions\n", monitored_count);
        return 0;
    }

    static void __exit buffer_overflow_exit(void) {
        int i, total_calls = 0, total_violations = 0;

        mutex_lock(&monitor_mutex);
        for (i = 0; i < monitored_count; i++) {
            if (monitored_funcs[i].active) {
                unregister_kprobe(&monitored_funcs[i].kp);
                total_calls += atomic_read(&monitored_funcs[i].call_count);
                total_violations += atomic_read(&monitored_funcs[i].violation_count);
                monitored_funcs[i].active = false;
            }
        }
        mutex_unlock(&monitor_mutex);

        if (proc_entry)
            proc_remove(proc_entry);

        pr_info("Buffer Overflow Detector: Exiting (calls: %d, violations: %d)\n",
               total_calls, total_violations);
    }

    module_init(buffer_overflow_init);
    module_exit(buffer_overflow_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Enhanced Anti-Buffer Overflow Detection Driver for Linux Kernel 6.3+");
    MODULE_VERSION("2.0");
