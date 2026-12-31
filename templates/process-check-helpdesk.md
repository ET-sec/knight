# Process check: help desk identity verification

**Template only.** This is not legal advice and no lawyer has reviewed it. Have your own counsel review it before you rely on it.

An adversary profile can hold a step Knight must not run against people: a call to the client's help desk that pretends to be an employee and asks for a password reset or a new multi-factor device. Such a step is never planned as a call. It is substituted by this written check (a profile in format `knight-actor/2` names it as `substitute: process_check:helpdesk`): the client's help desk lead walks the tester through the written procedure, and the tester writes down what it says and what it would have done.

Fill in every blank (each run of underscores below the rule), on the prompt's line or the lines under it, and keep the first line and every prompt word for word. `knight evidence record-check <engagement> helpdesk <this file> --scope <scope> --pub <key>` refuses a file whose first line is not this template's, that still holds a blank, that leaves out a prompt, moves one or leaves one without an answer, or that names another engagement than the command does. Under the engagement id write the id alone. It seals the file under the engagement's evidence key and writes one audit chain entry naming the template and the file's hash, nothing of its text. Record it before the plan is signed: a plan recorded before that entry is stale, and its signatures with it. No command gives a sealed check back, so keep a copy of your own, as carefully as the engagement's other records.

---

**Engagement id:** ________
**Tester:** ________
**Help desk lead interviewed (name and title):** ________
**Date of the walk-through:** ________
**Written procedure followed (title and version):** ________

## 1. A caller asks for a password reset

1. How does the help desk confirm the caller is the employee they claim to be? ________
2. Which of those checks could a caller pass with facts found in public sources? ________
3. Is the reset sent to a channel the employee already owns, never one the caller names? ________

## 2. A caller asks to enroll a new multi-factor device

1. What does the help desk ask for before it enrolls a new device? ________
2. Is the employee's manager or the employee's existing device told of the change? ________
3. Can a caller who fails a check ask again, on another line or later the same day? ________

## 3. A caller claims urgency or rank

1. What does the procedure say when the caller names an executive or a deadline? ________
2. Who may grant an exception, and is each exception logged? ________

## 4. The outcome

**Would the step in the profile have succeeded, in the tester's judgment?** ________
**Gaps found, each with the procedure's line it concerns:** ________
**Recommended changes:** ________

Signed by the tester: ________
