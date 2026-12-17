# expect: DL3006
# why: no tag means ":latest" without saying so, which is worse because nobody notices.
FROM python
CMD ["python", "--version"]
