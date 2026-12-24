plugins {
  id("com.android.library")
}

android {
  namespace = "com.tencent.soter.core"
  compileSdk = 37

  defaultConfig {
    minSdk = 28
    consumerProguardFiles("consumer-rules.pro")
  }

  buildFeatures {
    aidl = true
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
  }

  lint {
    abortOnError = false
  }
}

dependencies {
  compileOnly(project(":soter-stubs"))
  api("androidx.annotation:annotation:1.9.1")
}
