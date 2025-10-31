\
    // USB Device Whitelisting Driver (Updated for Linux Kernel 6.3+)
    #include <linux/module.h>
    #include <linux/kernel.h>
    #include <linux/usb.h>
    #include <linux/proc_fs.h>
    #include <linux/seq_file.h>
    #include <linux/mutex.h>

    #define DEFAULT_VENDOR_ID 0x0781 // Example: SanDisk
    #define DEFAULT_PRODUCT_ID 0x5567
    #define MAX_WHITELIST_ENTRIES 16

    struct whitelist_entry {
        u16 vendor_id;
        u16 product_id;
        bool active;
        char description[64];
    };

    static struct whitelist_entry whitelist[MAX_WHITELIST_ENTRIES];
    static int whitelist_count = 0;
    static DEFINE_MUTEX(whitelist_mutex);
    static atomic_t blocked_devices = ATOMIC_INIT(0);
    static atomic_t allowed_devices = ATOMIC_INIT(0);
    static struct proc_dir_entry *proc_entry;

    // Parameters for dynamic configuration
    static int whitelisted_vendor_id = DEFAULT_VENDOR_ID;
    static int whitelisted_product_id = DEFAULT_PRODUCT_ID;

    module_param(whitelisted_vendor_id, int, 0644);
    MODULE_PARM_DESC(whitelisted_vendor_id, "Whitelisted USB vendor ID");
    module_param(whitelisted_product_id, int, 0644);
    MODULE_PARM_DESC(whitelisted_product_id, "Whitelisted USB product ID");

    static bool is_device_whitelisted(u16 vendor_id, u16 product_id) {
        int i;

        mutex_lock(&whitelist_mutex);
        for (i = 0; i < whitelist_count; i++) {
            if (whitelist[i].active && 
                whitelist[i].vendor_id == vendor_id && 
                whitelist[i].product_id == product_id) {
                mutex_unlock(&whitelist_mutex);
                return true;
            }
        }
        mutex_unlock(&whitelist_mutex);
        return false;
    }

    static int add_to_whitelist(u16 vendor_id, u16 product_id, const char *desc) {
        mutex_lock(&whitelist_mutex);

        if (whitelist_count >= MAX_WHITELIST_ENTRIES) {
            mutex_unlock(&whitelist_mutex);
            return -ENOSPC;
        }

        whitelist[whitelist_count].vendor_id = vendor_id;
        whitelist[whitelist_count].product_id = product_id;
        whitelist[whitelist_count].active = true;
        strncpy(whitelist[whitelist_count].description, desc, 
               sizeof(whitelist[whitelist_count].description) - 1);
        whitelist[whitelist_count].description[63] = '\0';

        whitelist_count++;
        mutex_unlock(&whitelist_mutex);
        return 0;
    }

    // Device table - we'll match all USB devices for filtering
    static struct usb_device_id usb_whitelist_table[] = {
        { .match_flags = USB_DEVICE_ID_MATCH_DEVICE,
          .bDeviceClass = USB_CLASS_PER_INTERFACE },
        {}
    };
    MODULE_DEVICE_TABLE(usb, usb_whitelist_table);

    static int usb_whitelist_probe(struct usb_interface *interface, 
                                  const struct usb_device_id *id) {
        struct usb_device *dev = interface_to_usbdev(interface);

        if (is_device_whitelisted(dev->descriptor.idVendor, dev->descriptor.idProduct)) {
            atomic_inc(&allowed_devices);
            pr_info("USB Whitelist: Allowed device (Vendor: %04x, Product: %04x)\n",
                   dev->descriptor.idVendor, dev->descriptor.idProduct);
            return 0;
        }

        atomic_inc(&blocked_devices);
        pr_alert("USB Whitelist: BLOCKED unauthorized device (Vendor: %04x, Product: %04x)\n",
                dev->descriptor.idVendor, dev->descriptor.idProduct);

        // Return error to prevent device from being used
        return -ENODEV;
    }

    static void usb_whitelist_disconnect(struct usb_interface *interface) {
        struct usb_device *dev = interface_to_usbdev(interface);
        pr_info("USB Whitelist: Device disconnected (Vendor: %04x, Product: %04x)\n",
               dev->descriptor.idVendor, dev->descriptor.idProduct);
    }

    static struct usb_driver usb_whitelist_driver = {
        .name = "usb_whitelist",
        .probe = usb_whitelist_probe,
        .disconnect = usb_whitelist_disconnect,
        .id_table = usb_whitelist_table,
    };

    static int proc_show(struct seq_file *m, void *v) {
        int i;

        seq_printf(m, "USB Device Whitelist Status:\n");
        seq_printf(m, "Allowed devices: %d\n", atomic_read(&allowed_devices));
        seq_printf(m, "Blocked devices: %d\n", atomic_read(&blocked_devices));
        seq_printf(m, "\nWhitelist entries:\n");

        mutex_lock(&whitelist_mutex);
        for (i = 0; i < whitelist_count; i++) {
            if (whitelist[i].active) {
                seq_printf(m, "  %04x:%04x - %s\n", 
                          whitelist[i].vendor_id, 
                          whitelist[i].product_id,
                          whitelist[i].description);
            }
        }
        mutex_unlock(&whitelist_mutex);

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

    static int __init usb_whitelist_init(void) {
        int ret;

        pr_info("USB Whitelist: Initializing for kernel 6.3+ (Default: %04x:%04x)\n",
               whitelisted_vendor_id, whitelisted_product_id);

        // Add default entry to whitelist
        ret = add_to_whitelist(whitelisted_vendor_id, whitelisted_product_id, "Default allowed device");
        if (ret) {
            pr_err("USB Whitelist: Failed to add default entry\n");
            return ret;
        }

        // Create proc entry
        proc_entry = proc_create("usb_whitelist", 0444, NULL, &proc_fops);
        if (!proc_entry) {
            pr_warn("USB Whitelist: Failed to create proc entry\n");
        }

        ret = usb_register(&usb_whitelist_driver);
        if (ret) {
            pr_err("USB Whitelist: Failed to register USB driver\n");
            if (proc_entry)
                proc_remove(proc_entry);
            return ret;
        }

        pr_info("USB Whitelist: Successfully registered with %d entries\n", whitelist_count);
        return 0;
    }

    static void __exit usb_whitelist_exit(void) {
        usb_deregister(&usb_whitelist_driver);
        if (proc_entry)
            proc_remove(proc_entry);

        pr_info("USB Whitelist: Exiting (allowed: %d, blocked: %d)\n",
               atomic_read(&allowed_devices), atomic_read(&blocked_devices));
    }

    module_init(usb_whitelist_init);
    module_exit(usb_whitelist_exit);
    MODULE_LICENSE("GPL");
    MODULE_AUTHOR("Security Team");
    MODULE_DESCRIPTION("Enhanced USB Device Whitelisting Driver for Linux Kernel 6.3+");
    MODULE_VERSION("2.0");
