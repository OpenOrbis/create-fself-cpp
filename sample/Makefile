ELF2OELF ?= ../build/create_fself_cpp
ELF2SELF ?= ./make_fself.py
CC       := clang
LD       := ld.lld

PS4_HOST ?= ps4
PS4_PORT ?= 9021

CFLAGS  := -target x86_64-scie-ps4
LDFLAGS := -m elf_x86_64 -z max-page-size=0x4000 -pie -T eboot.x

AUTHID   := 0x3800000000000022
AUTHINFO := 00 00 00 00 00 00 00 00 00 00 00 00 00 1C 00 40 00 FF 00 00 00 00 \
            00 80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 80 \
            00 40 00 40 00 00 00 00 00 00 00 80 00 00 00 00 00 00 00 08 00 40 \
            FF FF 00 00 00 F0 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
            00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
            00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
            00 00 00 00

all: eboot.bin

eboot.o: eboot.c
	$(CC) -c $(CFLAGS) -o $@ $^

eboot.elf: eboot.o
	$(LD) $(LDFLAGS) -o $@ $^

eboot.oelf: eboot.elf
	$(ELF2OELF) -t eboot -i $^ -o $@

eboot.bin: eboot.oelf
	$(ELF2SELF) --ptype fake --paid $(AUTHID) --auth-info "$(AUTHINFO)" $^ $@

test: eboot.bin
	socat - TCP:$(PS4_HOST):$(PS4_PORT) < $^

clean:
	rm -f eboot.o eboot.elf eboot.oelf eboot.bin


