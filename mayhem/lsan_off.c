// LeakSanitizer off for every fuzz/standalone binary (SPEC 6.2 item 15).
int __lsan_is_turned_off(void) { return 1; }
