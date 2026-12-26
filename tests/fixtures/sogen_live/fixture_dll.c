/* Benign freestanding Windows x64 DLL used only by the integration test. */
typedef unsigned long long u64;

__declspec(dllexport) __attribute__((noinline)) u64 fixture_add(u64 value)
{
    volatile u64 local[4];
    local[0] = value;
    local[3] = 7;
    return local[0] + local[3];
}

int __stdcall DllMain(void *module, unsigned long reason, void *reserved)
{
    (void)module;
    (void)reason;
    (void)reserved;
    return 1;
}
