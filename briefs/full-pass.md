# Brief: full app pass (one tester covers every main flow)

Read AGENT_BRIEF.md first: its tools, rules and final report files all apply.
Only the mission and the budget change: about 60 actions, spread over the
sections below. Give each section a fair try, then move on: a section you cannot
reach is a finding ("not reachable from X"), not the end of the test.
Start each section header in `report.md` with its number, and say which screenshots
belong to it.

1. Sign-up, up to the human check. Use the test address of your persona.
   Stop at the first human check (captcha, "I am human", puzzle, e-mail or SMS code):
   screenshot it, write it down, and go back. Never try to solve, skip or get around it.
   Report what happened before it (errors, wiped fields, timeouts).
2. Guest feed and playback. Without an account: open each main tab, wait about
   5 s on each, scroll, open one item and play it. Report spinners that never end,
   blank or black screens, and missing error or empty states.
3. Search. Search two common words and one nonsense word. Open a result.
   Check the empty-result screen.
4. Profiles. Open a creator's profile from the feed or a search result, then
   your own profile button. Note what a guest is allowed to see.
5. Background and foreground. During playback and on a feed: `gesture.sh home`,
   wait 5 s, `gesture.sh open`. The app must come back where it was. Then
   `gesture.sh relaunch` once and check where you land.
6. Offline. The tools cannot cut the phone's network here (the tester itself
   needs it). Do not try. Instead, report every place where a slow or failed
   load showed no message and no retry.
7. Crashes. If the app disappears, note the last action, take a screenshot,
   `gesture.sh open`, and carry on. Crash reports are collected for you after the
   run (results/<persona>/crashes/): just say when each crash happened.

In `findings.json`, add `"section": <1-7>` to each issue.
