# Brakeman in a small Ruby image (the same base as lab 20's bundler-audit image).
FROM ruby:3.4-slim
RUN gem install brakeman -v 8.1.1 --no-document
