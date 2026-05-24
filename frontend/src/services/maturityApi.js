import axios from "axios";

const API_BASE =
  "http://127.0.0.1:8000";

export async function getMaturity() {

  const response = await axios.get(

    `${API_BASE}/killchain/maturity`

  );

  return response.data;
}
