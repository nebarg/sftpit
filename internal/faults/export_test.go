package faults

// SetChance makes e draw the numbers it compares with each Probability from
// chance.
func (e *Engine) SetChance(chance func() float64) { e.chance = chance }
