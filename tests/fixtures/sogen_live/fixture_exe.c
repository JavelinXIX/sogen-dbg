/* No CRT, filesystem, network, subprocesses or registry operations. */
typedef unsigned long long u64;

__declspec(dllimport) u64 fixture_add(u64 value);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int code);

__declspec(dllexport) volatile u64 fixture_result = 0xfeedfaceULL;
__declspec(dllexport) volatile u64 fixture_gate = 0;

__declspec(dllexport) __attribute__((noinline)) void fixture_marker(void)
{
    /* A second, stable code breakpoint after the DLL call. */
    fixture_result = fixture_result;
}

__declspec(dllexport) __attribute__((noinline)) void fixture_spin(void)
{
    /* The integration test pauses the guest here and releases the gate. */
    while (fixture_gate == 0) { }
}

__declspec(dllexport) void fixture_entry(void)
{
    fixture_result = fixture_add(0x1111ULL);
    fixture_result = fixture_add(0x1234ULL);
    fixture_marker();
    fixture_spin();
    ExitProcess(fixture_result == 0x123bULL ? 0 : 1);
}
