# Stability 23.1–24.0

## 23.1.0

Configured agents retain their history even outside the global sample.

## 23.2.0

Invalid TCP ports do not count as measurements.

## 23.3.0

Invalid scheduled coverage metadata results in UNKNOWN.

## 23.4.0

Thread startup failure leaves the task in ERROR, not RUNNING.

## 23.5.0

Route comparison requires a valid destination and normalizes IPv6.

## 23.6.0

ZIP verification rejects Windows device names padded before an extension.

## 23.7.0

Network snapshots are validated and published atomically; hard-link support is required.

## 23.8.0

Sequential scheduling checks cancellation again before executing a task.

## 23.9.0

CI rejects testcases nested inside arbitrary JUnit elements.

## 24.0.0

DNS rules reconcile summary counters against query rows before issuing a verdict.
