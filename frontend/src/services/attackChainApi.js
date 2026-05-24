import axios from "axios";

const API_BASE =
  "http://127.0.0.1:8000";

export async function getAttackChain() {

  const response = await axios.get(

    `${API_BASE}/attack-chain/live`

  );

  return response.data;
}
