package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
)

type classifier81 [4]float64
type example81 struct {
	X classifier81
	Y float64
}

func features81(pairs, top int, n int) classifier81 {
	if n < 1 {
		return classifier81{}
	}
	a, b := float64(pairs)*2/float64(n), float64(top)/float64(n)
	return classifier81{1, a, b, a * b}
}
func sample81(r *rand.Rand) example81 {
	label := r.IntN(2)
	n := 10 + r.IntN(991)
	a, b := r.Float64(), r.Float64()
	if label == 0 {
		a = a * a * .6
		b = b * b * .8
	} else {
		a = .2 + .8*a
		b = .15 + .75*b
	}
	pairs := int(a * float64(n) / 2)
	top := max(1, min(n-pairs, int(b*float64(n))))
	return example81{features81(pairs, top, n), float64(label)}
}
func (w classifier81) predict(x classifier81) float64 {
	var v float64
	for j := range w {
		v += w[j] * x[j]
	}
	return 1 / (1 + math.Exp(-v))
}
func fit81() classifier81 {
	r := rand.New(rand.NewPCG(81, 100))
	var w classifier81
	data := make([]example81, 6000)
	for i := range data {
		data[i] = sample81(r)
	}
	for epoch := range 32 {
		for _, d := range data {
			err := d.Y - w.predict(d.X)
			for j, x := range d.X {
				w[j] += (err*x - .00015*w[j]) * (.04 / float64(1+epoch/8))
			}
		}
	}
	return w
}

var trained81 = sync.OnceValue(fit81)

func trainingReport81() {
	w := trained81()
	r := rand.New(rand.NewPCG(381, 20))
	var tp, tn, fp, fn int
	for range 2000 {
		d := sample81(r)
		flag := w.predict(d.X) >= .65
		switch {
		case flag && d.Y == 1:
			tp++
		case flag:
			fp++
		case d.Y == 1:
			fn++
		default:
			tn++
		}
	}
	fmt.Printf("Synthetic only. Train 6000, holdout 2000, threshold 0.65. TP %d TN %d FP %d FN %d. Weights %v\n", tp, tn, fp, fn, w)
}
func modelScore81(pairs, top, n int) int {
	if n < 10 {
		return -1
	}
	return int(math.Round(100 * trained81().predict(features81(pairs, top, n))))
}
