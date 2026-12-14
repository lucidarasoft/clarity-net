<!-- The body of a pull request merged into main becomes the release notes: write it for people who use ClarityNet. -->

- <what changed for people, in simple words, with commands in `backticks`>

Update: normal
<!-- Does this change matter to people who already run ClarityNet? Keep "normal" for features and small fixes.
     "Update: important - <one line why>" for fixes people should get soon (wrong data, lost data).
     "Update: critical - <one line why>" for security fixes. The owner decides when merging. -->

Closes #

### Checklist
- [ ] Tests added in `tests/test_<module>.py` (a bug fix has a test that fails without the fix)
- [ ] `python -m unittest discover -s tests` passes
- [ ] Standard library only, Python 3.8 and newer
- [ ] UI text is short and in simple English, and explanations are behind an "i" pill
- [ ] Checked light and dark themes and phone width (for page changes)
