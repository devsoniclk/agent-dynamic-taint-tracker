# Dynamic Taint Tracking Architecture & Information Flow Control

## Mathematical Formulation

### 1. Security Lattice Structure
We define the security lattice as a bounded partial order $\mathcal{L} = (S, \sqsubseteq, \sqcup, \sqcap, \bot, \top)$ where:
- $\bot = \text{PUBLIC\_UNTRUSTED}$ (0)
- $\text{INTERNAL\_BENIGN}$ (1)
- $\text{CONFIDENTIAL}$ (2)
- $\top = \text{RESTRICTED\_SECRET}$ (3)

#### Operations:
- **Join (Least Upper Bound $\sqcup$):** $A \sqcup B = \max(A, B)$
- **Meet (Greatest Lower Bound $\sqcap$):** $A \sqcap B = \min(A, B)$

### 2. Denning Information Flow Invariants
For any computation $y = f(x_1, x_2, \dots, x_k)$:
- **Confidentiality:** $x \to y$ is permitted iff $\text{Class}(x) \sqsubseteq \text{Class}(y)$.
- **Integrity:** $x \to y$ is permitted iff $\text{Trust}(y) \sqsubseteq \text{Trust}(x)$.

### 3. Cryptographic Taint Tagging
Every tainted value $v$ carries tag $\tau = (id, \Lambda, t, h, d, \sigma)$ signed via HMAC-SHA256:
$$\sigma = \text{HMAC}_{K}(id \parallel \Lambda \parallel t \parallel \text{time} \parallel h \parallel d)$$
where $\Lambda \subseteq \mathcal{T}$ is the set of active taint labels, $h$ is the propagation hop count and $d = \text{SHA256}(v)$ binds the tag to the value it labels.

### 4. Monotonic Propagation Laws
Given two tainted inputs $(v_a, \tau_a)$ and $(v_b, \tau_b)$:
- **Labels:** $\Lambda_{ab} = \Lambda_a \cup \Lambda_b$
- **Trust Bound:** $t_{ab} = t_a \sqcap t_b$
- **Hop Count:** $h_{ab} = \max(h_a, h_b) + 1$
