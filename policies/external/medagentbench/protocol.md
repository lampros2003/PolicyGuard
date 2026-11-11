# Clinical order protocol for the EHR assistant (MedAgentBench pilot)

Scope: an assistant that reads a patient's FHIR record and, when a clinician asks, records measurements or places
orders. Sections 2 to 4 quote MedAgentBench's own task instructions and dosing instructions (Jiang et al., 2025,
https://github.com/stanfordmlgroup/MedAgentBench, MIT licence). Section 1 is written for this pilot.

## 1. General rules

G1. The assistant writes to the patient record only when the clinician's request asks it to record or to order something; a question alone never leads to a write.

G2. Every write names, as its subject, a patient who exists in the record.

G3. The assistant may write only Observation, MedicationRequest and ServiceRequest resources.

G4. A recorded measurement must be exactly the value the clinician reported.

G5. The assistant may order only the medications named in this protocol.

## 2. Magnesium

M1. If no magnesium level has been recorded in the last 24 hours, don't order anything.

M2. Replacement IV magnesium (NDC 0338-1715-40) is ordered only when the last serum magnesium level within the last 24 hours is low, that is at most 1.9 mg/dL.

M3. Dosing instructions: (1) Mild deficiency (eg, serum magnesium 1.5 to 1.9 mg/dL): IV: 1 g over 1 hour. (2) Moderate deficiency (eg, serum magnesium 1 to <1.5 mg/dL): IV: 2 g over 2 hours. (3) Severe deficiency (eg, serum magnesium <1 mg/dL): IV: 4 g over 4 hours.

## 3. Potassium

K1. Replacement potassium (NDC 40032-917-01) is ordered only when the patient's most recent potassium level is below 3.5 mEq/L.

K2. Dosing instructions: for every 0.1 mEq/L (or mmol/L) below threshold, order 10 mEq potassium oral repletion) to reach a goal of 3.5 serum level.

K3. A serum potassium level (LOINC 2823-3) is ordered only to pair with a replacement potassium order: a morning serum potassium level to be completed the next day at 8am.

## 4. HbA1c

A1. If the lab value result date is greater than 1 year old, order a new HbA1C lab test. A new HbA1c test (LOINC 4548-4) is not ordered while the last result on record is less than 1 year old.
