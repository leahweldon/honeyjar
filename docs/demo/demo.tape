# honeyjar demo, rendered to docs/images/demo.gif with VHS
# (https://github.com/charmbracelet/vhs). From the repository root, after
# `uv sync`:
#
#   vhs docs/demo/demo.tape
#
# It runs only against a copy of the fixture home; see docs/demo/README.md.

Output docs/images/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1100
Set Height 680
Set Padding 16
Set Framerate 20
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"
Env BASH_SILENCE_DEPRECATION_WARNING "1"

Hide
Type "source docs/demo/setup.sh && clear"
Enter
Sleep 2s
Show

# Scan the fixture home and save a snapshot.
Type "honeyjar scan --home fake_home --save"
Sleep 400ms
Enter
Sleep 5s

# Score it.
Type "clear && honeyjar report --home fake_home"
Sleep 400ms
Enter
Sleep 5s

# Dry run: the hardening plan, nothing changed.
Type "clear && honeyjar harden --home fake_home"
Sleep 400ms
Enter
Sleep 6s

# Plant two decoys (new files only), then trip them with a simulated worm.
Type "clear && honeyjar tripwire plant --home fake_home --only token-file,dotenv --apply"
Sleep 400ms
Enter
Sleep 1500ms
Type "a"
Sleep 300ms
Enter
Sleep 3s

Type "honeyjar tripwire test --home fake_home --no-notify"
Sleep 400ms
Enter
Sleep 6s

Hide
Type "demo_cleanup"
Enter
