/** A row of numbered boxes joined by arrows: how a feature works, from the first step to the last. */
export type FlowStep = { where: string; title: string; text: string };

export function FlowSteps({ steps, label }: { steps: FlowStep[]; label: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'stretch', gap: 6, flexWrap: 'wrap', margin: '12px 0' }} aria-label={label}>
      {steps.map((step, i) => (
        <div key={step.title} style={{ display: 'flex', alignItems: 'center', gap: 6, flex: '1 1 170px' }}>
          <div style={{ flex: 1, alignSelf: 'stretch', border: '1px solid #e6dcc8', borderRadius: 8, padding: '8px 10px', background: '#fdfbf6' }}>
            <div style={{ fontSize: '11px', color: '#8b6914', fontWeight: 700 }}>STEP {i + 1} · {step.where}</div>
            <div style={{ fontWeight: 600, fontSize: '13px', margin: '2px 0' }}>{step.title}</div>
            <div style={{ fontSize: '12px', color: '#78644e' }}>{step.text}</div>
          </div>
          {i < steps.length - 1 && <div aria-hidden="true" style={{ color: '#8b6914', fontSize: '18px' }}>→</div>}
        </div>
      ))}
    </div>
  );
}
