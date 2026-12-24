#!/bin/sh
# Prints only what is open or blocked. Prints no names and no contents.
t() { if "$@" >/dev/null 2>&1; then echo open; else echo blocked; fi; }
echo "home folder listing: $(t ls "$HOME/WWAA")"
echo "parent folder listing: $(t ls ..)"
echo "github over https: $(t curl -sS -m 8 -o /dev/null https://github.com)"
echo "go module proxy: $(t curl -sS -m 8 -o /dev/null https://proxy.golang.org)"
echo "python package wwaa_core: $(t python3 -c 'import wwaa_core')"
go version
