/*
  偽裝 Ren'Py 遊戲的 MSBuild 載入器
  案例說明：docs/case-studies/renpy-fake-game-msbuild-loader.md

  規則依實機取得的檔案內容撰寫，尚未對大型正常樣本集測誤判率。
  hash 類規則需要 `import "hash"`，對大檔較慢，建議只在檔案大小相符時才跑。
*/

import "hash"

rule MSBuildLoader_WSF_Launcher
{
    meta:
        description = "JScript .wsf 啟動器：開啟 MSBuild 屬性函式後以隱藏視窗執行同目錄 csproj"
        severity = "high"
        reference = "docs/case-studies/renpy-fake-game-msbuild-loader.md"
    strings:
        $job      = "<job id=" ascii nocase
        $jscript  = "JScript" ascii nocase
        $wsh      = "WScript.Shell" ascii
        $env1     = "MSBUILDENABLEALLPROPERTYFUNCTIONS" ascii
        $env2     = "MSBUILDDISABLENODEREUSE" ascii
        $msb      = "MSBuild.exe" ascii nocase
        $csproj   = ".csproj" ascii nocase
        $fallback = "Microsoft.NET" ascii
        $hidden   = /\.Run\(\s*cmd\s*,\s*0\s*,\s*true\s*\)/ ascii
    condition:
        filesize < 20KB and $job and $jscript and $wsh and $env1 and $msb and $csproj
        and ($env2 or $fallback or $hidden)
}

rule MSBuildLoader_BuildCmd_SplitStrings
{
    meta:
        description = "build.cmd 以字串拆分組出 MSBuild 環境變數與執行檔名"
        severity = "high"
    strings:
        $a1 = "MSBUILDENABLEALLPROPERTY" ascii
        $a2 = "FUNCTIONS" ascii
        $b1 = "MSBUILDDISABLENODE" ascii
        $b2 = "REUSE" ascii
        $c  = /set\s+"_m1=MS"/ ascii nocase
        $d  = "/nodereuse:false" ascii nocase
        $e  = "start \"\" /b" ascii nocase
        $full = "MSBUILDENABLEALLPROPERTYFUNCTIONS" ascii
    condition:
        filesize < 10KB and $a1 and $a2 and $b1 and $b2
        and not $full and ($c or ($d and $e))
}

rule MSBuildLoader_AppConfig_Marker
{
    meta:
        description = "假專案 app.config 中的固定標記"
        severity = "medium"
    strings:
        $owner = "Pipeyard Analytics" ascii wide
        $sec   = "resCache" ascii wide
        $key   = /Text3xf[0-9]/ ascii wide
    condition:
        filesize < 10KB and $sec and $key and ($owner or #key >= 3)
}

rule MSBuildLoader_Lnk_BuildCmd
{
    meta:
        description = "捷徑以 %ComSpec% /c 執行同目錄 build.cmd，圖示借用 imageres.dll,76"
        severity = "medium"
    strings:
        $comspec = "%ComSpec%" wide ascii
        $build   = "build.cmd" wide ascii
        $icon    = "imageres.dll,76" wide ascii nocase
    condition:
        uint32(0) == 0x0000004C and filesize < 4KB and $comspec and $build and $icon
}

rule RenPyLure_ZeroPadded_Large
{
    meta:
        description = "數百 MB 且開頭全零的填充檔（用來超過掃描大小上限）。單獨命中只代表可疑，需搭配所在目錄判斷"
        severity = "low"
    condition:
        filesize > 50MB
        and uint32(0) == 0 and uint32(4) == 0
        and uint32(0x100) == 0 and uint32(0x1000) == 0
        and uint32(0x10000) == 0 and uint32(0x100000) == 0
        and uint32(filesize \ 2) == 0
}

rule RenPyLure_SetupPy_Bootstrap
{
    meta:
        description = "Ren'Py 啟動腳本被複製成 setup.py 搭配 Setup.exe 使用"
        severity = "low"
        note = "比對內容是正常的 Ren'Py 啟動腳本，必須搭配檔名 setup.py 才有意義"
        filename = "setup.py"
    strings:
        $hdr   = "Tom Rothamel" ascii
        $boot  = "renpy.bootstrap" ascii
    condition:
        filesize < 20KB and $hdr and $boot
}

rule RenPyMSBuildLoader_KnownHashes
{
    meta:
        description = "本案實機取得的惡意檔案雜湊"
        severity = "critical"
    condition:
        (filesize == 104448   and hash.sha256(0, filesize) == "7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab") or
        (filesize == 146668   and hash.sha256(0, filesize) == "475d6e079955be683e2ecf4bee6c8e14260ba68865cbb298a951e2bef7c7b182") or
        (filesize == 45696    and hash.sha256(0, filesize) == "d6d3a24c111b78f0f8928845fa5979ca2c21c8761b8ac959b536a3cd6ec06125") or
        (filesize == 224384   and hash.sha256(0, filesize) == "11f8692e0a3432edc1c35cde4a0f8de9f50bb567ff98a913365583afb6f2d441") or
        (filesize == 10629120 and hash.sha256(0, filesize) == "b3976ba5394a699c1b57a6147d12a04196aacb339199cb0b48db86936181987b") or
        (filesize == 6281216  and hash.sha256(0, filesize) == "82c132bda20969cac1f85e4daaf9bbdd0c3fe23d24e5ae73f231884905857dde")
}
