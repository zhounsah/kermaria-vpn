//! LAB_ONLY: deterministic model, not a consensus protocol or physical fencing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    A,
    B,
}
impl Node {
    fn index(self) -> usize {
        match self {
            Self::A => 0,
            Self::B => 1,
        }
    }
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoQuorum,
    NodeUnavailable,
    FenceUnavailable,
    FenceUnverified,
    NotOwner,
}

/// Structured, secret-free simulation event. The address is a LAB_ONLY documentation-only IP address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: &'static str,
    pub node: Node,
    pub term: u64,
    pub endpoint: Option<&'static str>,
}

/// Independent simulated access point: checks every frame against fencing and epoch.
#[derive(Default)]
struct AccessPoint {
    isolated: [bool; 2],
    owner: Option<Node>,
    epoch: u64,
}
impl AccessPoint {
    fn accepts(&self, node: Node, epoch: u64) -> bool {
        !self.isolated[node.index()] && self.owner == Some(node) && self.epoch == epoch
    }
}

/// Central test oracle for two servers, a separate witness and an external simulated fence.
/// It has no sockets, persistence, clocks, NICs, or authority over real infrastructure.
pub struct LabCluster {
    running: [bool; 2],
    frozen: [bool; 2],
    link_between_nodes: bool,
    witness_running: bool,
    witness_link: [bool; 2],
    fence_available: bool,
    fence_effective: bool,
    access: AccessPoint,
    active: [bool; 2],
    owner: Option<Node>,
    term: u64,
    endpoint: Option<&'static str>,
    events: Vec<Event>,
}

impl Default for LabCluster {
    fn default() -> Self {
        Self {
            running: [true; 2],
            frozen: [false; 2],
            link_between_nodes: true,
            witness_running: true,
            witness_link: [true; 2],
            fence_available: true,
            fence_effective: true,
            access: AccessPoint::default(),
            active: [false; 2],
            owner: None,
            term: 0,
            endpoint: None,
            events: Vec::new(),
        }
    }
}
impl LabCluster {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn owner(&self) -> Option<Node> {
        self.owner
    }
    pub fn active(&self, node: Node) -> bool {
        self.active[node.index()] && self.access.accepts(node, self.term)
    }
    pub fn isolated(&self, node: Node) -> bool {
        self.access.isolated[node.index()]
    }
    /// Simulate a frame presented directly to the independent access point, including stale epochs.
    pub fn access_accepts(&self, node: Node, epoch: u64) -> bool {
        self.access.accepts(node, epoch)
    }
    pub fn endpoint(&self) -> Option<&'static str> {
        self.endpoint
    }
    pub fn term(&self) -> u64 {
        self.term
    }
    pub fn events(&self) -> &[Event] {
        &self.events
    }
    fn log(&mut self, kind: &'static str, node: Node) {
        self.events.push(Event {
            kind,
            node,
            term: self.term,
            endpoint: self.endpoint,
        });
    }
    fn available(&self, node: Node) -> bool {
        self.running[node.index()] && !self.frozen[node.index()]
    }
    /// A vote is counted only over a mutual simulated link to a live voter.
    pub fn has_quorum(&self, node: Node) -> bool {
        self.available(node)
            && (usize::from(self.link_between_nodes && self.available(node.other()))
                + usize::from(self.witness_running && self.witness_link[node.index()])
                >= 1)
    }
    /// Elect and acquire one simulated hub/bridge. Failure keeps the previous owner record.
    pub fn acquire(&mut self, node: Node) -> Result<(), Error> {
        if !self.available(node) {
            return Err(Error::NodeUnavailable);
        }
        if !self.has_quorum(node) {
            self.log("acquire_denied_no_quorum", node);
            return Err(Error::NoQuorum);
        }
        if let Some(previous) = self.owner {
            // A matching node name after restart does not prove the previous
            // incarnation has stopped. Require the same fence as a failover.
            if !self.fence_available {
                self.log("fence_unavailable", previous);
                return Err(Error::FenceUnavailable);
            }
            // An acknowledged command is deliberately insufficient: observe the effect.
            if self.fence_effective {
                self.access.isolated[previous.index()] = true;
            }
            if self.access.accepts(previous, self.term) {
                self.log("fence_unverified", previous);
                return Err(Error::FenceUnverified);
            }
            self.log("fence_effect_verified", previous);
        }
        self.term = self.term.checked_add(1).expect("LAB_ONLY term exhausted");
        self.owner = Some(node);
        self.access.isolated[node.index()] = false;
        self.access.owner = Some(node);
        self.access.epoch = self.term;
        self.active[node.index()] = true;
        self.endpoint = Some(match node {
            Node::A => "192.0.2.10",
            Node::B => "192.0.2.11",
        });
        self.log("acquired", node);
        Ok(())
    }
    /// Responsive minority stops itself; a frozen process cannot, so fencing remains necessary.
    pub fn reconcile(&mut self) {
        for node in [Node::A, Node::B] {
            if self.active(node) && self.available(node) && !self.has_quorum(node) {
                self.active[node.index()] = false;
                if self.owner == Some(node) {
                    self.endpoint = None;
                }
                self.log("quorum_lost_stopped", node);
            }
        }
    }
    pub fn set_node(&mut self, node: Node, running: bool, frozen: bool) {
        self.running[node.index()] = running;
        self.frozen[node.index()] = frozen;
        // A stopped process has no forwarding; restart is always closed.
        if !running {
            self.active[node.index()] = false;
        }
        if !running && self.owner == Some(node) {
            self.endpoint = None;
        }
        self.log(
            if running {
                "node_started_or_changed"
            } else {
                "node_stopped"
            },
            node,
        );
    }
    pub fn restart(&mut self, node: Node) {
        self.running[node.index()] = true;
        self.frozen[node.index()] = false;
        self.active[node.index()] = false;
        if self.owner == Some(node) {
            self.endpoint = None;
        }
        self.log("restart_closed", node);
    }
    pub fn set_links(&mut self, between_nodes: bool, witness_a: bool, witness_b: bool) {
        self.link_between_nodes = between_nodes;
        self.witness_link = [witness_a, witness_b];
    }
    pub fn set_witness(&mut self, running: bool) {
        self.witness_running = running;
    }
    pub fn set_fence(&mut self, available: bool, effective: bool) {
        self.fence_available = available;
        self.fence_effective = effective;
    }
}
