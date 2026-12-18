# bundler-audit in a small Ruby image; the advisory database is mounted at run time.
FROM ruby:3.4-slim
RUN gem install bundler-audit -v 0.9.3 --no-document
