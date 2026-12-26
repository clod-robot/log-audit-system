// 日志审计系统 — Jenkins 构建流水线
// 模式 A（默认）：仅构建 —— 源码同步 → 质量闸门 → 后端打包 → 前端构建 → 制品归档
// 模式 B（勾选 DO_DEPLOY）：全链路 —— 复用 deploy/cicd_run.sh（构建+部署 192.168.100.3+冒烟+回归）
// 说明：项目暂无 git 仓库，从本机源码目录同步到 Jenkins 工作区构建

pipeline {
  agent any

  options {
    timestamps()
    buildDiscarder(logRotator(numToKeepStr: '20', artifactNumToKeepStr: '10'))
    timeout(time: 90, unit: 'MINUTES')
    disableConcurrentBuilds()
  }

  parameters {
    booleanParam(name: 'DO_DEPLOY', defaultValue: false, description: '勾选后执行全链路：重建 + 部署到 192.168.100.3 + 冒烟 + 接口回归')
    booleanParam(name: 'SKIP_TESTS', defaultValue: true, description: '后端打包跳过单元测试')
    choice(name: 'NPM_MODE', choices: ['ci', 'install'], description: '前端依赖安装方式：ci 严格按 lock 文件，install 允许更新')
  }

  environment {
    SRC_DIR        = 'C:\\Users\\Administrator\\WorkBuddy\\2026-11-21-18-34-02\\log-audit-system'
    JAVA_HOME      = 'C:\\Program Files\\Java\\jdk-21.0.12.1'
    MVN            = 'C:\\software\\apache-maven-3.9.9\\bin\\mvn.cmd'
    MAVEN_SETTINGS = 'C:\\Users\\Administrator\\.m2\\settings.xml'
    MAVEN_REPO     = 'C:/Users/Administrator/.m2/repository'
    NPM_CACHE      = 'C:\\Users\\Administrator\\AppData\\Roaming\\npm-cache'
    GITBASH        = 'C:\\Program Files\\Git\\bin\\bash.exe'
    PATH           = "C:\\Program Files\\Java\\jdk-21.0.12.1\\bin;C:\\software\\python;C:\\Program Files\\nodejs;C:\\Program Files\\Git\\bin;${env.PATH}"
  }

  stages {

    stage('01 源码同步') {
      steps {
        bat label: 'robocopy 源码到工作区',
          script: '''
@echo off
echo SOURCE: %SRC_DIR%
echo WORKSPACE: %CD%
robocopy "%SRC_DIR%" "%CD%" /E /XD node_modules target dist output .git .idea /XF *.zip /NFL /NDL /NJH /NJS /NC /NS >nul
if %ERRORLEVEL% GEQ 8 (
  echo [FAIL] robocopy errorlevel %ERRORLEVEL%
  exit /b %ERRORLEVEL%
)
echo [OK] 源码已同步（robocopy 0-7 均为正常）
exit /b 0
'''
      }
    }

    stage('02 密钥扫描') {
      steps {
        bat label: 'secret scan（硬编码凭据与危险模式阻断）',
          script: '''
@echo off
python deploy/secret_scan.py
if errorlevel 1 exit /b 1
exit /b 0
'''
      }
    }

    stage('03 质量闸门') {
      steps {
        bat label: 'Mapper 绑定校验 / 禁用 MyBatis-Plus',
          script: '''
@echo off
python deploy/tools/verify_mapper_bindings.py
if errorlevel 1 exit /b 1
findstr /s /i /m /c:"com.baomidou" backend\\src\\*.* backend\\pom.xml >"%TEMP%\\mp_hits.txt" 2>nul
if not errorlevel 1 (
  echo [FAIL] 检测到 MyBatis-Plus 引用（规范要求纯 MyBatis XML）：
  type "%TEMP%\\mp_hits.txt"
  exit /b 1
)
echo [OK] 未发现 MyBatis-Plus 引用
exit /b 0
'''
      }
    }

    stage('04 后端构建') {
      when { expression { return !params.DO_DEPLOY } }
      steps {
        bat label: 'mvn clean package',
          script: '''
@echo off
cd backend
if /i "%SKIP_TESTS%"=="true" (
  call "%MVN%" -B -s "%MAVEN_SETTINGS%" -Dmaven.repo.local=%MAVEN_REPO% clean package -DskipTests
) else (
  call "%MVN%" -B -s "%MAVEN_SETTINGS%" -Dmaven.repo.local=%MAVEN_REPO% clean package
)
if errorlevel 1 exit /b 1
'''
      }
    }

    stage('05 前端构建') {
      when { expression { return !params.DO_DEPLOY } }
      steps {
        bat label: 'npm 依赖安装 + vite build',
          script: '''
@echo off
cd frontend
set "npm_config_cache=%NPM_CACHE%"
if /i "%NPM_MODE%"=="ci" (
  call npm ci --no-audit --no-fund
) else (
  call npm install --no-audit --no-fund
)
if errorlevel 1 exit /b 1
call npm run build:prod
if errorlevel 1 exit /b 1
'''
      }
    }

    stage('06 制品校验') {
      when { expression { return !params.DO_DEPLOY } }
      steps {
        bat label: 'SHA-256 清单',
          script: '''
@echo off
python deploy/tools/gen_sha256.py
if errorlevel 1 exit /b 1
exit /b 0
'''
      }
    }

    stage('07 全链路部署') {
      when { expression { return params.DO_DEPLOY } }
      steps {
        bat label: 'deploy/cicd_run.sh 全链路',
          script: '''
@echo off
"%GITBASH%" -lc "cd '$(cygpath -u "%CD%")' && CICD_ROOT='$(cygpath -u "%CD%")' bash deploy/cicd_run.sh"
if errorlevel 1 exit /b 1
'''
      }
    }
  }

  post {
    always {
      archiveArtifacts artifacts: 'backend/target/*.jar, frontend/dist/**, artifacts.sha256, output/cicd/**/CI_CD_REPORT.md, output/cicd/**/pipeline.log', allowEmptyArchive: true, fingerprint: true
    }
    success {
      echo '流水线执行成功'
    }
    failure {
      echo '流水线执行失败，请查看上方阶段日志'
    }
  }
}
