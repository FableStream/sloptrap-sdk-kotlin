plugins {
    kotlin("jvm") version "2.1.0"
}

group = "org.sloptrap"
version = "2.0.0"

repositories {
    mavenCentral()
}

kotlin {
    jvmToolchain(17)
}
