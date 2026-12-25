#include "textflag.h"

// func int80()
// It asks for the process id through the 32 bit system call interface.
TEXT ·int80(SB),NOSPLIT,$0
	MOVL $20, AX
	INT $0x80
	RET
