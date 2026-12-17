# expect: DL3013,DL3042
# why: "pip install flask" pulls whatever is newest today, including a hijacked release if
#      a maintainer account is taken over; the pip cache adds megabytes of junk.
FROM python:3.13-slim
RUN pip install flask requests
