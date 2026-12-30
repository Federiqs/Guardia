# User guide

For people who use a Mac every day and are not computer specialists.
[In italiano](guida.it.md)

## What it does

guardia takes a look at a few important things on your Mac:

- whether the protections of macOS are on;
- whether any of the programs that start by themselves is unusual;
- whether some files with passwords or keys are open to other accounts.

For each thing it finds, it explains what it is, why it may be normal and what you
can do.

## What it does not do

**guardia is not an antivirus.** It does not look for viruses, does not remove them
and does not watch the Mac while you use it. If it finds nothing, only the few
things it checked are fine. Always keep the protections of macOS on.

## Using it

1. Open Guardia and press **Check this computer**. The check changes nothing. It can
   take up to a couple of minutes.
2. macOS may ask whether guardia can open Desktop, Documents or Downloads. You can
   say no: guardia skips those folders and tells you.
3. Read the results calmly. There are three labels:
   - **Not urgent**: good to know, often fine as it is;
   - **Worth fixing**: take care of it when you can;
   - **Look at this soon**: read it today. It does not mean the Mac is infected.
4. If guardia can make a fix, there is a button, **See what would change**. It shows
   how things are now and how they will be. Nothing happens until you press **Make
   this change**. **Not now** leaves everything as it is.
5. For system settings guardia shows the steps, and you do them.

## Going back

Open **Changes made**, find the change and press **Go back**.

If the file was replaced in the meantime, if its permissions were changed or if
something else is now in its place, guardia stops and touches nothing. What is
needed to go back is in guardia's own folder: if you delete it, changes can no
longer be undone.

## Questions

**What does "could not tell" mean?**
guardia could not read that information. It is neither good nor bad news: check it
yourself with the steps shown.

**What does "the check is incomplete" mean?**
Nothing was found, but guardia could not look at everything. The lines below say
what was left out, for example folders it was not allowed to open.

**It found a program that starts by itself and I do not recognise it.**
Search for its name or ask someone experienced before deciding. You can also turn it
off with guardia: the program is not deleted, and you can go back unless another
entry with the same name was created. It takes effect at your next login.

**A program stopped working after a change.**
Go back from **Changes made**, then restart the program. If you had turned off an
automatic start, log out and in again.

**I think I have a virus.**
guardia is not the right tool. Ask someone experienced for help, and do not type
important passwords on that Mac until it has been checked.

**Is my data sent to anyone?**
No. guardia does not use the internet. If you copy the results to ask for help, read
them first: they contain names of files and folders.

**Does it ask for the administrator password?**
No, never. If a program that looks like guardia asks for it, do not type it.
