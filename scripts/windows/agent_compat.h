/* Forced-include header for building DOSBox-X's agent on Windows (see scripts/build_dosbox.ps1).
 *
 * The pinned release's vs/config.h targets Windows XP (_WIN32_WINNT 0x0501), so the SDK hides
 * CancelIoEx, which the agent's named-pipe transport calls. Raising _WIN32_WINNT for the whole
 * build is not an option: other bundled code (enet.h) then clashes with the SDK's inet_ntop.
 * So declare just this one Vista+ function, with the SDK's own signature (BOOL = int,
 * HANDLE = void *), and leave everything else as upstream configures it. */
#ifndef DBXXTENDER_AGENT_COMPAT_H
#define DBXXTENDER_AGENT_COMPAT_H
#ifdef _WIN32
#ifdef __cplusplus
extern "C" {
#endif
struct _OVERLAPPED;
__declspec(dllimport) int __stdcall CancelIoEx(void *hFile, struct _OVERLAPPED *lpOverlapped);
#ifdef __cplusplus
}
#endif
#endif
#endif
