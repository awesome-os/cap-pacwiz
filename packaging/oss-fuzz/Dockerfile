# OSS-Fuzz build image for pacwiz (goes to projects/pacwiz/ in google/oss-fuzz)
# pinned (Scorecard), moved forward by Dependabot; OSS-Fuzz itself builds from the tag
FROM gcr.io/oss-fuzz-base/base-builder-rust@sha256:728df31ce4865904cf5a222e2744af838873cf4bb5f30d6931a5614788d25261
RUN git clone --depth 1 https://github.com/rootcoder007/pacwiz pacwiz
WORKDIR pacwiz
COPY build.sh $SRC/
