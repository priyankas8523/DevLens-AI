# source this before running maven
#
# NO SECRETS IN THIS FILE. It is tracked in git, so anything put here is
# committed and published. Secrets go in .env, which is gitignored:
#
#   set -a; source .env; set +a     # credentials, ignored by git
#   source ./env.sh                 # toolchain, this file
#   mvn spring-boot:run
#
# See .env.example for the shape.
export JAVA_HOME="/c/Program Files/Java/jdk-21"
export PATH="$JAVA_HOME/bin:$PWD/.tools/apache-maven-3.9.16/bin:$PATH"
