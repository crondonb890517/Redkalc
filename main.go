// Redkalc: calculadora de red con interfaz gráfica (Fyne).
package main

import (
	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"

	"netcalc/internal/domain"
)

func main() {
	a := app.New()
	w := a.NewWindow("Redkalc")

	entry := widget.NewEntry()
	entry.SetPlaceHolder("CIDR o dirección, ej. 192.168.1.0/24 o 2001:db8::/32")
	result := widget.NewMultiLineEntry()
	result.Disable()

	analyze := func() {
		in := entry.Text
		if in == "" {
			result.SetText("Introduce una red o dirección.")
			return
		}
		p, is4, err := domain.ParseNetwork(in)
		if err != nil {
			result.SetText("Error: " + err.Error())
			return
		}
		if is4 {
			r, err := domain.AnalyzeIPv4(p.String())
			if err != nil {
				result.SetText("Error: " + err.Error())
				return
			}
			result.SetText(
				"Red:        " + r.Network.String() + "\n" +
					"Prefijo:    /" + itoa(r.Prefix) + "\n" +
					"Máscara:    " + r.Mask.String() + "\n" +
					"Wildcard:   " + r.Wildcard.String() + "\n" +
					"Broadcast:  " + r.Broadcast.String() + "\n" +
					"Utilizable: " + r.UsableFirst.String() + " - " + r.UsableLast.String() + "\n" +
					"Total:      " + r.Total.String() + "\n" +
					"Hosts:      " + r.HostUsable.String() + "\n" +
					"Convención: " + r.Convention,
			)
			return
		}
		r, err := domain.AnalyzeIPv6(p.String())
		if err != nil {
			result.SetText("Error: " + err.Error())
			return
		}
		last := domain.LastAddr(p)
		result.SetText(
			"Red:       " + r.Network.String() + "\n" +
				"Prefijo:   /" + itoa(r.Prefix) + "\n" +
				"Primera:   " + r.First.String() + "\n" +
				"Última:    " + last.String() + "\n" +
				"Total:     " + r.Total.String(),
		)
	}

	btn := widget.NewButton("Analizar", analyze)
	entry.OnSubmitted = func(string) { analyze() }

	w.SetContent(container.NewVBox(
		widget.NewLabel("Red IPv4/IPv6:"),
		entry,
		btn,
		widget.NewSeparator(),
		result,
	))
	w.Resize(fyne.NewSize(480, 400))
	w.ShowAndRun()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
