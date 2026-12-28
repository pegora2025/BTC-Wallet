allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    // C1: compileSdk ماژول پلاگین‌ها (مثل :bdk_flutter پین‌شده روی ۳۳) به ۳۶ ارتقا می‌یابد —
    // کتابخانه‌های androidx موجود حداقل ۳۴ می‌خواهند (الگوی رسمی Flutter برای تداخل AAR)
    afterEvaluate {
        if (project.extensions.findByName("android") != null) {
            val androidExt = project.extensions.getByName("android")
            try {
                val current = androidExt.javaClass.getMethod("getCompileSdkVersion").invoke(androidExt) as? Int
                if (current == null || current < 36) {
                    androidExt.javaClass
                        .getMethod("setCompileSdkVersion", Int::class.javaPrimitiveType)
                        .invoke(androidExt, 36)
                }
            } catch (e: Exception) {
                println("compileSdk override skipped for ${project.name}: ${e.message}")
            }
        }
    }
    project.evaluationDependsOn(":app")
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
