#include "libc/nt/codegen.h"
.imp	iphlpapi,__imp_GetIfEntry2,GetIfEntry2

	.text.windows
	.ftrace1
GetIfEntry2:
	.ftrace2
#ifdef __x86_64__
	push	%rbp
	mov	%rsp,%rbp
	mov	%rdi,%rcx
	sub	$32,%rsp
	call	*__imp_GetIfEntry2(%rip)
	leave
#elif defined(__aarch64__)
	mov	x0,#0
#endif
	ret
	.endfn	GetIfEntry2,globl
	.previous
