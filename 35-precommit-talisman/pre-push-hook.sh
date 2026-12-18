#!/bin/sh
# Git pre-push hook: Talisman checks every commit that is about to leave this machine.
# Git passes the refs being pushed on stdin, which Talisman reads.
exec talisman --githook pre-push
