# CapyLocal cloud build

这个目录由 `solve/tools/prep_cloud_build.py` 生成，只包含编译 CapyLocal.dylib 所需的源文件。

## 怎么用

```bash
git init
git add .
git commit -m "build CapyLocal"
git branch -M main
git remote add origin https://github.com/<you>/<repo>.git
git push -u origin main
```

push 后进 GitHub → Actions → **Build CapyLocal** → 等 3~5 分钟 → 下载 artifact
`CapyLocal-<n>`，里面是 `CapyLocal.dylib`（arm64 + arm64e fat binary）。

## 不用它的方法

Actions 页右侧有 **Run workflow** 按钮，手动触发也行，不需要 push。

## 编完怎么用

dylib 在 Windows 上注入 IPA（这条已经验证过，不需要云端）：

```bash
python solve/pack/inject_ipa.py \
  --ipa "CapyPlayer_Decrypted 2.ipa" \
  --dylib CapyLocal.dylib \
  --out CapyPlayer_local.ipa
```

产物丢进 TrollStore 安装。
