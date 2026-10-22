#!/bin/sh
# Accepts user "test" with password "secret".
user=$(sed -n 1p "$1")
pass=$(sed -n 2p "$1")
[ "$user" = "test" ] && [ "$pass" = "secret" ]
