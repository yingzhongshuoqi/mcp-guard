//go:build windows

package i18n

import (
	"os"

	"golang.org/x/sys/windows"
)

const langIDChinesePrimary = 0x04

var (
	modKernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procGetUserDefaultUILanguage  = modKernel32.NewProc("GetUserDefaultUILanguage")
)

func detectOSLocale() Lang {
	// Respect explicit POSIX locale env vars if set (e.g. Git Bash, CI, tests).
	if lang, ok := detectLocaleFromEnv(os.LookupEnv); ok {
		return lang
	}
	if err := procGetUserDefaultUILanguage.Find(); err != nil {
		return EN
	}
	langID, _, _ := procGetUserDefaultUILanguage.Call()
	return langFromWin32LangID(uint16(langID))
}

func langFromWin32LangID(langID uint16) Lang {
	// Win32 PRIMARYLANGID(lgid) = lgid & 0x03FF.
	if langID&0x03FF == langIDChinesePrimary {
		return ZH
	}
	return EN
}
