//go:build !windows

package i18n

import "os"

func detectOSLocale() Lang {
	if lang, ok := detectLocaleFromEnv(os.LookupEnv); ok {
		return lang
	}
	return EN
}
