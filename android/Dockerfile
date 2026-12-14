# Build image for the Android app: the pinned Rust nightly (rust/rust-toolchain.toml) with the
# Android targets and cargo-ndk, Go (amneziawg-go for the VPNs on this device), a JDK, Gradle, the
# Android SDK and NDK.
FROM golang:1.25.14 AS go
FROM rust:1.85-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless unzip \
 && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install nightly-2026-11-15 --profile minimal --component rust-src,clippy,rustfmt \
 && rustup default nightly-2026-11-15 \
 && rustup target add aarch64-linux-android x86_64-linux-android
RUN cargo install cargo-ndk --version 3.5.4 --locked
ENV ANDROID_HOME=/opt/android-sdk ANDROID_SDK_ROOT=/opt/android-sdk \
    ANDROID_NDK_HOME=/opt/android-sdk/ndk/27.2.12479018 GRADLE_HOME=/opt/gradle-8.11.1
RUN mkdir -p $ANDROID_HOME/cmdline-tools \
 && curl -sSLo /tmp/tools.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip \
 && unzip -q /tmp/tools.zip -d $ANDROID_HOME/cmdline-tools \
 && mv $ANDROID_HOME/cmdline-tools/cmdline-tools $ANDROID_HOME/cmdline-tools/latest \
 && rm /tmp/tools.zip \
 && yes | $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --licenses >/dev/null \
 && $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --install "platform-tools" "platforms;android-35" \
      "build-tools;35.0.0" "ndk;27.2.12479018" >/dev/null \
 && chmod -R a+rX $ANDROID_HOME
RUN curl -sSLo /tmp/gradle.zip https://services.gradle.org/distributions/gradle-8.11.1-bin.zip \
 && unzip -q /tmp/gradle.zip -d /opt && rm /tmp/gradle.zip
ENV PATH=$GRADLE_HOME/bin:$PATH
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
